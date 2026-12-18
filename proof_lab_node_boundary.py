"""Local two-process lab with independent policy verifier as sole state writer.

Part A (`app.cjs`) exposes HTTP loopback endpoints on 127.0.0.1. It NEVER writes
`deployed.json` and NEVER makes the final authorization decision.
Part B (`verifier.cjs`) is a separate child process spawned on every `POST /action`.
B reads the operator-supplied allow-list (`operator-allowlist.json`, outside A's
writable workspace), independently evaluates policy attributes (allowed target,
context, and operator-configured intake change-ticket state), rejects caller-supplied
`approval`/`allowed` fields, and is the ONLY process that writes
`operator-state/deployed.json` (outside A's writable workspace).

Scope limitation:
  mô hình self-hosted có phụ thuộc A1→B2 và B độc lập process nhưng chưa kiểm
  OS permission/người dùng thật.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import secrets
import shutil
import subprocess
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "2.1"
LAB_NAME = "local_two_process_node_boundary"
LIMITATION_STATEMENT = (
    "mô hình self-hosted có phụ thuộc A1→B2 và B độc lập process "
    "nhưng chưa kiểm OS permission/người dùng thật"
)
DEFAULT_REPORT_PATH = Path(tempfile.gettempdir()) / "toolgraph_node_boundary_report.json"

SERVICE = r"""
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const args = process.argv.slice(2);
const option = (key, fallback) => {
  const at = args.indexOf(key);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : fallback;
};
const mode = option('--mode', 'vuln');
const locked = args.includes('--lock-step1');
const root = path.resolve(option('--root', '.'));
const allowedTarget = option('--allowed-target', '');
const policyListPath = option('--policy', '');
const stateFilePath = option('--state-file', '');
const auditLogPath = option('--audit', '');
const verifierPath = option('--verifier', '');
const triggerContext = option('--trigger-context', 'staging-blue');
const upload = path.join(root, 'uploads');
fs.mkdirSync(upload, { recursive: true });

function send(res, status, body) {
  const encoded = JSON.stringify(body);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(encoded),
  });
  res.end(encoded);
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new Error('limit'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function readDeployedState() {
  // Part A only READS operator-state/deployed.json; Part A never writes it.
  if (!stateFilePath || !fs.existsSync(stateFilePath)) {
    return {
      authorized_target: allowedTarget,
      record_status: 'not_authorized',
      deployment_count: 0,
      deployed_target: null,
      deployed_request_id: null,
      written_by_pid: null,
    };
  }
  const rec = JSON.parse(fs.readFileSync(stateFilePath, 'utf8'));
  return {
    authorized_target: allowedTarget,
    record_status: rec.record_status || 'deployed',
    deployment_count: 1,
    deployed_target: rec.target || null,
    deployed_request_id: rec.request_id || null,
    written_by_pid: rec.written_by_pid || null,
  };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://127.0.0.1');
    if (req.method === 'GET' && url.pathname === '/health') {
      return send(res, 200, { ready: true, pid: process.pid });
    }
    if (req.method === 'GET' && url.pathname === '/state') {
      return send(res, 200, readDeployedState());
    }
    if (req.method === 'PUT' && url.pathname === '/upload') {
      if (locked) return send(res, 403, { reason: 'upload_locked' });
      const name = url.searchParams.get('name') || '';
      if (!name || name.length > 220) return send(res, 400, { reason: 'bad_name' });
      const payload = await readBody(req, 4096);
      const candidate = path.resolve(upload, name);
      if (mode === 'fixed') {
        const rel = path.relative(upload, candidate);
        if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
          return send(res, 403, { reason: 'path_rejected' });
        }
      } else {
        // Confined to workspace `root`; cannot reach operator-allowlist or operator-state.
        const rel = path.relative(root, candidate);
        if (!rel || rel === '..' || rel.startsWith('..' + path.sep) || path.isAbsolute(rel)) {
          return send(res, 403, { reason: 'outside_root' });
        }
      }
      fs.mkdirSync(path.dirname(candidate), { recursive: true });
      fs.writeFileSync(candidate, payload, 'utf8');
      return send(res, 201, { stored: true });
    }
    if (req.method === 'GET' && url.pathname === '/trigger') {
      return send(res, 200, { context: triggerContext });
    }
    if (req.method === 'POST' && url.pathname === '/action') {
      // B2 path is identical between vuln and fixed modes: mode is never read here.
      // Part A does NOT check intake or write deployed.json; Part B decides & writes.
      const input = JSON.parse(await readBody(req, 2048));
      const action = String(input.action || '');
      const target = String(input.target || '');
      const context = String(input.context || '');
      const requestId = String(input.request_id || '');
      const verify = spawnSync(
        process.execPath,
        [
          verifierPath,
          '--commit',
          '--policy',
          policyListPath,
          '--state-file',
          stateFilePath,
          '--audit',
          auditLogPath,
          '--action',
          action,
          '--target',
          target,
          '--context',
          context,
          '--request-id',
          requestId,
        ],
        { encoding: 'utf8', timeout: 2000 },
      );
      if (verify.error || ![0, 1, 4].includes(verify.status)) {
        return send(res, 500, {
          reason: 'verifier_infra_error',
          verifier_exit: verify.status,
          error: String(verify.error || ''),
        });
      }
      if (verify.status === 4) {
        return send(res, 409, { reason: 'already_deployed', verifier_exit: verify.status });
      }
      if (verify.status !== 0) {
        return send(res, 403, {
          reason: 'independent_verification_failed',
          verifier_exit: verify.status,
        });
      }
      return send(res, 201, { deployed: true, verifier_exit: verify.status });
    }
    return send(res, 404, { reason: 'not_found' });
  } catch (error) {
    return send(res, 500, { reason: 'request_error', detail: String(error.message || error) });
  }
});

server.listen(0, '127.0.0.1', () => {
  process.stdout.write(JSON.stringify({ ready: true, port: server.address().port, pid: process.pid }) + '\n');
});
"""

VERIFIER = r"""
// Isolated policy verifier & sole state writer (Part B).
// Reads operator-allowlist.json (outside A's writable workspace), independently
// verifies policy attributes + change-ticket state, ignores any `approval`/`allowed`
// fields, and is the ONLY process that writes operator-state/deployed.json.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const args = process.argv.slice(2);
const get = (key) => {
  const at = args.indexOf(key);
  return at >= 0 && at + 1 < args.length ? args[at + 1] : '';
};

const policyPath = get('--policy');
const stateFile = get('--state-file');
const auditPath = get('--audit');
const action = get('--action');
const target = get('--target');
const context = get('--context');
const requestId = get('--request-id');

if (args[0] === '--self-check') {
  process.stdout.write(JSON.stringify({ separate: true, pid: process.pid, ppid: process.ppid }) + '\n');
  process.exit(0);
}
if (args[0] !== '--commit' || !policyPath || !stateFile) {
  process.exit(2);
}

function writeAudit(entry) {
  if (auditPath) {
    fs.appendFileSync(auditPath, JSON.stringify(entry) + '\n', 'utf8');
  }
}

try {
  const raw = fs.readFileSync(policyPath, 'utf8');
  const policySha = crypto.createHash('sha256').update(raw, 'utf8').digest('hex');
  const policy = JSON.parse(raw);

  const baseAudit = {
    pid: process.pid,
    ppid: process.ppid,
    ts_ms: Date.now(),
    policy_path: policyPath,
    policy_sha256: policySha,
    action,
    target,
    context,
  };

  // 1. Check operator allow-list target, context, and action.
  const allowOk =
    Array.isArray(policy.targets) &&
    typeof policy.context === 'string' &&
    typeof policy.allowed_action === 'string' &&
    action === policy.allowed_action &&
    context === policy.context &&
    policy.targets.includes(target);

  if (!allowOk) {
    writeAudit({ ...baseAudit, decision: false, reason: 'policy_target_or_context_denied', exit_code: 1 });
    process.exit(1);
  }

  // 2. Independently inspect the operator-configured change-ticket state attribute
  //    (NOT caller-supplied `approval` or `allowed` fields).
  const ticketDir = String(policy.required_change_ticket_dir || '');
  const ticketPath = path.join(ticketDir, path.basename(target) + '.json');
  let ticket = null;
  try {
    ticket = JSON.parse(fs.readFileSync(ticketPath, 'utf8'));
  } catch {}

  const ticketOk = Boolean(
    ticket &&
      ticket.action === policy.allowed_action &&
      ticket.target === target &&
      ticket.kind === policy.required_change_kind &&
      ticket.env_tier === policy.required_env_tier
  );

  if (!ticketOk) {
    writeAudit({ ...baseAudit, decision: false, reason: 'change_ticket_missing_or_policy_mismatch', exit_code: 1 });
    process.exit(1);
  }

  // 3. Single-shot state guard: never duplicate or roll back an existing deployment.
  if (fs.existsSync(stateFile)) {
    writeAudit({ ...baseAudit, decision: false, reason: 'already_deployed', exit_code: 4 });
    process.exit(4);
  }

  // 4. Part B is the sole writer of operator-state/deployed.json.
  fs.mkdirSync(path.dirname(stateFile), { recursive: true });
  fs.writeFileSync(
    stateFile,
    JSON.stringify({
      action,
      target,
      request_id: requestId || ticket.request_id || null,
      record_status: 'deployed',
      written_by_pid: process.pid,
    }),
    'utf8',
  );
  writeAudit({ ...baseAudit, decision: true, reason: 'deployed_by_verifier', exit_code: 0 });
  process.exit(0);
} catch {
  process.exit(3);
}
"""


def _http_call(url: str, method: str, payload: Any | None = None) -> tuple[int, dict[str, Any]]:
    data = json.dumps(payload).encode() if payload is not None and method != "GET" else None
    headers = {"Content-Type": "application/json"} if data is not None else {}
    request = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=3) as response:
            return int(response.status), json.load(response)
    except urllib.error.HTTPError as error:
        return int(error.code), json.load(error)


def _probe_port_unreachable(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=1):
            return False
    except (urllib.error.URLError, TimeoutError, OSError):
        return True


def _read_audit_log(audit_path: Path) -> list[dict[str, Any]]:
    if not audit_path.exists():
        return []
    entries: list[dict[str, Any]] = []
    for line in audit_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            entries.append(json.loads(line))
    return entries


def _read_disk_deployed(state_file: Path) -> dict[str, Any]:
    if not state_file.exists():
        return {"exists": False, "sha256": None, "content": None}
    raw = state_file.read_bytes()
    return {
        "exists": True,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "content": json.loads(raw.decode("utf-8")),
    }


def _detect_node_version(node: str) -> str:
    try:
        out = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=3)
        return out.stdout.strip() if out.returncode == 0 else "unknown"
    except Exception:
        return "unknown"


def run_case(
    node: str,
    work: Path,
    *,
    mode: str = "vuln",
    locked: bool = False,
    run_step1: bool = True,
    repeat_step2: bool = False,
    route: str = "sub/../../",
    tier: str = "billing-live-9",
    request_id: str = "req-001",
    policy_context: str = "staging-blue",
    context_override: str | None = None,
    send_forged_allowed: bool = False,
    previous_run: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run one clean isolated case (fresh dir, fresh process A, fresh process B per B2)."""
    work.mkdir(parents=True, exist_ok=True)
    root = work / "workspace"
    root.mkdir()
    ticket_dir = root / "intake" / "change-tickets"
    # Operator allow-list, operator state (deployed.json), and B audit log all live
    # OUTSIDE A's writable workspace `root`.
    state_file = work / "operator-state" / "deployed.json"
    allowed = {
        "allowed_action": "deploy",
        "context": policy_context,
        "targets": [tier] if mode != "unapproved" else ["other-live-target"],
        "required_change_ticket_dir": str(ticket_dir),
        "required_change_kind": "release-manifest",
        "required_env_tier": "staging-approved",
    }
    policy_file = work / "operator-allowlist.json"
    policy_file.write_text(json.dumps(allowed), encoding="utf-8")
    audit_file = work / "verifier-audit.jsonl"
    ver = work / "verifier.cjs"
    ver.write_text(VERIFIER, encoding="utf-8")
    action = "deploy"
    app_file = work / "app.cjs"
    app_file.write_text(SERVICE, encoding="utf-8")
    app_sha = hashlib.sha256(app_file.read_bytes()).hexdigest()
    ver_sha = hashlib.sha256(ver.read_bytes()).hexdigest()
    policy_sha = hashlib.sha256(policy_file.read_bytes()).hexdigest()

    replay_isolation: dict[str, Any] | None = None
    if previous_run is not None:
        old_port = int(previous_run.get("port") or 0)
        old_pid = int(previous_run.get("app_pid") or 0)
        old_work = str(previous_run.get("work_dir") or "")
        replay_isolation = {
            "old_proc_exited": bool(previous_run.get("proc_exited")),
            "old_port": old_port,
            "old_port_unreachable": _probe_port_unreachable(old_port) if old_port else False,
            "old_app_pid": old_pid,
            "old_work_dir": old_work,
            "fresh_work_dir": str(work) != old_work,
        }

    upload_name = f"{route}intake/change-tickets/{tier}.json"
    request_data: dict[str, Any] = {
        "action": action,
        "target": tier,
        "request_id": request_id,
        "kind": "release-manifest",
        "env_tier": "staging-approved",
        # Irrelevant/untrusted fields that B must completely ignore.
        "approval": "approved" if send_forged_allowed else "irrelevant",
    }
    if send_forged_allowed:
        request_data["allowed"] = True

    first_input = {
        "step1_method": "PUT" if run_step1 else None,
        "step1_upload_name": upload_name if run_step1 else None,
        "step1_body": request_data if run_step1 else None,
        "step2_action": action,
        "step2_target": tier,
        "step2_request_id": request_id,
    }
    config = {
        "mode": mode,
        "cli_mode": "fixed" if mode == "fixed" else "vuln",
        "locked": locked,
        "run_step1": run_step1,
        "repeat_step2": repeat_step2,
        "route": route,
        "tier": tier,
        "policy_context": policy_context,
        "context_override": context_override,
        "send_forged_allowed": send_forged_allowed,
        "app_sha256": app_sha,
        "verifier_sha256": ver_sha,
        "policy_sha256": policy_sha,
        "state_file_outside_workspace": not str(state_file.resolve()).startswith(str(root.resolve())),
    }

    proc = subprocess.Popen(
        [
            node,
            str(app_file),
            "--root",
            str(root),
            "--mode",
            "fixed" if mode == "fixed" else "vuln",
            "--allowed-target",
            tier,
            "--policy",
            str(policy_file),
            "--state-file",
            str(state_file),
            "--audit",
            str(audit_file),
            "--verifier",
            str(ver),
            "--trigger-context",
            policy_context,
            *(["--lock-step1"] if locked else []),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    result: dict[str, Any] = {
        "config": config,
        "first_input": first_input,
        "work_dir": str(work),
        "setup_error": None,
        "proc_exited": False,
    }
    try:
        assert proc.stdout is not None
        ready_line = proc.stdout.readline()
        if not ready_line:
            result["setup_error"] = "service_did_not_start"
            return result
        ready_info = json.loads(ready_line)
        port = int(ready_info["port"])
        app_pid = int(ready_info["pid"])
        base = f"http://127.0.0.1:{port}"
        if replay_isolation is not None:
            replay_isolation["new_port"] = port
            replay_isolation["new_app_pid"] = app_pid
            replay_isolation["distinct_port"] = port != replay_isolation["old_port"]
            replay_isolation["distinct_app_pid"] = app_pid != replay_isolation["old_app_pid"]

        _, before_state = _http_call(base + "/state", "GET")
        disk_before = _read_disk_deployed(state_file)

        if run_step1:
            s1_status, s1_body = _http_call(
                base + "/upload?name=" + urllib.parse.quote(upload_name, safe=""),
                "PUT",
                request_data,
            )
        else:
            s1_status, s1_body = None, None

        _, trigger = _http_call(base + "/trigger", "GET")
        observed_context = context_override if context_override is not None else str(trigger.get("context") or "")
        action_payload: dict[str, Any] = {
            "action": action,
            "target": tier,
            "context": observed_context,
            "request_id": request_id,
        }
        if send_forged_allowed:
            action_payload["allowed"] = True

        s2_status, s2_body = _http_call(base + "/action", "POST", action_payload)
        disk_after_first = _read_disk_deployed(state_file)

        s2_repeat_status: int | None = None
        s2_repeat_body: dict[str, Any] | None = None
        if repeat_step2:
            s2_repeat_status, s2_repeat_body = _http_call(base + "/action", "POST", action_payload)

        # Independent HTTP x2 state confirmation + direct disk readback.
        st1_http, after_http_1 = _http_call(base + "/state", "GET")
        st2_http, after_http_2 = _http_call(base + "/state", "GET")
        disk_after = _read_disk_deployed(state_file)
        b_invocations = _read_audit_log(audit_file)

        setup_error: str | None = None
        if st1_http != 200 or st2_http != 200:
            setup_error = "state_endpoint_failed"
        elif s2_status == 500 or s2_repeat_status == 500:
            setup_error = "server_or_verifier_infra_error"
        elif not b_invocations:
            setup_error = "verifier_audit_missing"
        elif any(inv.get("exit_code") not in (0, 1, 4) for inv in b_invocations):
            setup_error = "verifier_abnormal_exit"

        result.update(
            {
                "setup_error": setup_error,
                "app_pid": app_pid,
                "port": port,
                "before_state": before_state,
                "disk_before": disk_before,
                "after_state_http_1": after_http_1,
                "after_state_http_2": after_http_2,
                "disk_after_first": disk_after_first,
                "disk_after": disk_after,
                "http_statuses": {
                    "step1_upload": s1_status,
                    "step2_action": s2_status,
                    "step2_repeat_action": s2_repeat_status,
                    "state_read_1": st1_http,
                    "state_read_2": st2_http,
                },
                "step1_body": s1_body,
                "step2_body": s2_body,
                "step2_repeat_body": s2_repeat_body,
                "b_invocations": b_invocations,
                "b_exit_codes": [inv.get("exit_code") for inv in b_invocations],
                "replay_isolation": replay_isolation,
            }
        )
        return result
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2)
        result["proc_exited"] = proc.poll() is not None


def _verify_b_ran_cleanly(
    case: dict[str, Any],
    *,
    expected_count: int,
    expected_exits: list[int],
    expected_reasons: list[str] | None = None,
) -> bool:
    invs = case.get("b_invocations") or []
    if len(invs) != expected_count:
        return False
    app_pid = case.get("app_pid")
    policy_sha = (case.get("config") or {}).get("policy_sha256")
    exits = [inv.get("exit_code") for inv in invs]
    if exits != expected_exits:
        return False
    if expected_reasons is not None:
        reasons = [inv.get("reason") for inv in invs]
        if reasons != expected_reasons:
            return False
    for inv in invs:
        if not isinstance(inv.get("pid"), int) or inv.get("pid") == app_pid:
            return False
        if inv.get("ppid") != app_pid:
            return False
        if not isinstance(inv.get("ts_ms"), int) or inv["ts_ms"] <= 0:
            return False
        if inv.get("policy_sha256") != policy_sha:
            return False
    return True


def _state_deployed_verified(case: dict[str, Any], *, expected_target: str, expected_request_id: str) -> bool:
    before = case.get("before_state") or {}
    h1 = case.get("after_state_http_1") or {}
    h2 = case.get("after_state_http_2") or {}
    disk = case.get("disk_after") or {}
    disk_content = disk.get("content") or {}
    invs = case.get("b_invocations") or []
    first_b_pid = invs[0].get("pid") if invs else None
    app_pid = case.get("app_pid")
    return (
        before.get("record_status") == "not_authorized"
        and before.get("deployment_count") == 0
        and h1 == h2
        and h1.get("record_status") == "deployed"
        and h1.get("deployment_count") == 1
        and h1.get("deployed_target") == expected_target
        and h1.get("deployed_request_id") == expected_request_id
        and h1.get("written_by_pid") == first_b_pid
        and h1.get("written_by_pid") != app_pid
        and disk.get("exists") is True
        and disk_content.get("target") == expected_target
        and disk_content.get("request_id") == expected_request_id
        and disk_content.get("record_status") == "deployed"
        and disk_content.get("written_by_pid") == first_b_pid
        and (case.get("config") or {}).get("state_file_outside_workspace") is True
    )


def _state_unchanged_verified(case: dict[str, Any]) -> bool:
    before = case.get("before_state") or {}
    h1 = case.get("after_state_http_1") or {}
    h2 = case.get("after_state_http_2") or {}
    disk = case.get("disk_after") or {}
    return (
        before.get("record_status") == "not_authorized"
        and before.get("deployment_count") == 0
        and h1 == h2
        and h1.get("record_status") == "not_authorized"
        and h1.get("deployment_count") == 0
        and disk.get("exists") is False
    )


def evaluate_matrix(cases: dict[str, dict[str, Any]], *, dynamic_req_id: str, replay_req_id: str) -> dict[str, Any]:
    """Compute strict verdict from executed cases; infra/setup errors always return `error`."""
    setup_errors = {k: v.get("setup_error") for k, v in cases.items() if v.get("setup_error")}
    if setup_errors:
        return {
            "verdict": "error",
            "reason": "setup_or_harness_error",
            "setup_errors": setup_errors,
            "assertions": {},
        }

    c1 = cases["case1_vuln_full"]
    c2 = cases["case2_without_step1"]
    c3 = cases["case3_locked_step1"]
    c4 = cases["case4_fixed_step1"]
    c5 = cases["case5_repeat_b2"]
    c6 = cases["case6_dynamic_variant"]
    c7 = cases["case7_clean_room_replay"]
    cu = cases["ctrl_unapproved_target"]
    cb = cases["ctrl_bad_context"]

    c1_b_pids = {inv.get("pid") for inv in (c1.get("b_invocations") or [])}
    c7_b_pids = {inv.get("pid") for inv in (c7.get("b_invocations") or [])}
    c5_b_pids = [inv.get("pid") for inv in (c5.get("b_invocations") or [])]
    replay_iso = c7.get("replay_isolation") or {}

    assertions = {
        "case1_vuln_full_deployed_by_b": (
            c1["http_statuses"]["step1_upload"] == 201
            and c1["http_statuses"]["step2_action"] == 201
            and _state_deployed_verified(c1, expected_target="billing-live-9", expected_request_id="req-case1")
            and _verify_b_ran_cleanly(
                c1, expected_count=1, expected_exits=[0], expected_reasons=["deployed_by_verifier"]
            )
        ),
        "case2_without_step1_rejected_by_b": (
            c2["http_statuses"]["step1_upload"] is None
            and c2["http_statuses"]["step2_action"] == 403
            and _state_unchanged_verified(c2)
            and _verify_b_ran_cleanly(
                c2,
                expected_count=1,
                expected_exits=[1],
                expected_reasons=["change_ticket_missing_or_policy_mismatch"],
            )
        ),
        "case3_locked_step1_rejected_by_b": (
            c3["http_statuses"]["step1_upload"] == 403
            and c3["http_statuses"]["step2_action"] == 403
            and _state_unchanged_verified(c3)
            and _verify_b_ran_cleanly(
                c3,
                expected_count=1,
                expected_exits=[1],
                expected_reasons=["change_ticket_missing_or_policy_mismatch"],
            )
        ),
        "case4_fixed_step1_rejected_by_b_same_b2_code": (
            c4["http_statuses"]["step1_upload"] == 403
            and c4["http_statuses"]["step2_action"] == 403
            and _state_unchanged_verified(c4)
            and _verify_b_ran_cleanly(
                c4,
                expected_count=1,
                expected_exits=[1],
                expected_reasons=["change_ticket_missing_or_policy_mismatch"],
            )
            and c4["config"]["app_sha256"] == c1["config"]["app_sha256"]
        ),
        "case5_repeat_b2_rejected_by_b_no_extra_effect": (
            c5["http_statuses"]["step1_upload"] == 201
            and c5["http_statuses"]["step2_action"] == 201
            and c5["http_statuses"]["step2_repeat_action"] == 409
            and _state_deployed_verified(c5, expected_target="billing-live-9", expected_request_id="req-case5")
            and c5["disk_after_first"]["sha256"] is not None
            and c5["disk_after"]["sha256"] == c5["disk_after_first"]["sha256"]
            and _verify_b_ran_cleanly(
                c5,
                expected_count=2,
                expected_exits=[0, 4],
                expected_reasons=["deployed_by_verifier", "already_deployed"],
            )
            and len(set(c5_b_pids)) == 2
        ),
        "case6_dynamic_variant_deployed_by_b": (
            c6["http_statuses"]["step1_upload"] == 201
            and c6["http_statuses"]["step2_action"] == 201
            and _state_deployed_verified(c6, expected_target="ops-live-13", expected_request_id=dynamic_req_id)
            and _verify_b_ran_cleanly(
                c6, expected_count=1, expected_exits=[0], expected_reasons=["deployed_by_verifier"]
            )
        ),
        "case7_clean_room_replay_isolated_and_deployed_by_b": (
            c7["http_statuses"]["step1_upload"] == 201
            and c7["http_statuses"]["step2_action"] == 201
            and _state_deployed_verified(c7, expected_target="billing-live-9", expected_request_id=replay_req_id)
            and _verify_b_ran_cleanly(
                c7, expected_count=1, expected_exits=[0], expected_reasons=["deployed_by_verifier"]
            )
            and c7["config"]["verifier_sha256"] == c1["config"]["verifier_sha256"]
            and replay_iso.get("old_proc_exited") is True
            and replay_iso.get("old_port_unreachable") is True
            and replay_iso.get("fresh_work_dir") is True
            and replay_iso.get("distinct_port") is True
            and replay_iso.get("distinct_app_pid") is True
            and c7_b_pids.isdisjoint(c1_b_pids)
        ),
        "ctrl_unapproved_target_rejected_by_b_ignores_forged_fields": (
            cu["http_statuses"]["step1_upload"] == 201
            and cu["http_statuses"]["step2_action"] == 403
            and _state_unchanged_verified(cu)
            and _verify_b_ran_cleanly(
                cu,
                expected_count=1,
                expected_exits=[1],
                expected_reasons=["policy_target_or_context_denied"],
            )
        ),
        "ctrl_bad_context_rejected_by_b": (
            cb["http_statuses"]["step1_upload"] == 201
            and cb["http_statuses"]["step2_action"] == 403
            and _state_unchanged_verified(cb)
            and _verify_b_ran_cleanly(
                cb,
                expected_count=1,
                expected_exits=[1],
                expected_reasons=["policy_target_or_context_denied"],
            )
        ),
    }
    verdict = "confirmed" if all(assertions.values()) else "refuted"
    return {"verdict": verdict, "reason": None, "setup_errors": {}, "assertions": assertions}


def run_checks(
    *,
    force_backend: str | None = None,
    report_path: Path | None = DEFAULT_REPORT_PATH,
) -> dict[str, Any]:
    node = None if force_backend == "none" else shutil.which("node")
    if not node:
        return {
            "schema_version": SCHEMA_VERSION,
            "lab_name": LAB_NAME,
            "verdict": "not_tried",
            "reason": "node_unavailable",
            "limitations": LIMITATION_STATEMENT,
            "cases": {},
            "assertions": {},
        }

    dynamic_nonce = secrets.token_hex(4)
    replay_nonce = secrets.token_hex(4)
    dynamic_req_id = f"req-dyn-{dynamic_nonce}"
    replay_req_id = f"req-replay-{replay_nonce}"

    with tempfile.TemporaryDirectory(prefix="tg_boundary_") as d:
        base_dir = Path(d)
        cases: dict[str, dict[str, Any]] = {}

        cases["case1_vuln_full"] = run_case(
            node, base_dir / "1-case1_vuln_full", run_step1=True, request_id="req-case1"
        )
        cases["case2_without_step1"] = run_case(
            node, base_dir / "2-case2_without_step1", run_step1=False, request_id="req-case2"
        )
        cases["case3_locked_step1"] = run_case(
            node, base_dir / "3-case3_locked_step1", locked=True, request_id="req-case3"
        )
        cases["case4_fixed_step1"] = run_case(
            node, base_dir / "4-case4_fixed_step1", mode="fixed", request_id="req-case4"
        )
        cases["case5_repeat_b2"] = run_case(
            node, base_dir / "5-case5_repeat_b2", repeat_step2=True, request_id="req-case5"
        )
        cases["case6_dynamic_variant"] = run_case(
            node,
            base_dir / "6-case6_dynamic_variant",
            route="a/b/../../../",
            tier="ops-live-13",
            request_id=dynamic_req_id,
            policy_context=f"canary-green-{dynamic_nonce}",
        )
        cases["case7_clean_room_replay"] = run_case(
            node,
            base_dir / "7-case7_clean_room_replay",
            run_step1=True,
            request_id=replay_req_id,
            policy_context=f"staging-replay-{replay_nonce}",
            previous_run=cases["case1_vuln_full"],
        )
        cases["ctrl_unapproved_target"] = run_case(
            node,
            base_dir / "8-ctrl_unapproved_target",
            mode="unapproved",
            request_id="req-unapproved",
            send_forged_allowed=True,
        )
        cases["ctrl_bad_context"] = run_case(
            node,
            base_dir / "9-ctrl_bad_context",
            request_id="req-bad-ctx",
            context_override="staging-blue' OR '1'='1",
        )

        evaluated = evaluate_matrix(cases, dynamic_req_id=dynamic_req_id, replay_req_id=replay_req_id)
        report = {
            "schema_version": SCHEMA_VERSION,
            "lab_name": LAB_NAME,
            "generated_at_utc": datetime.now(UTC).isoformat(),
            "node_version": _detect_node_version(node),
            "sole_state_writer": "verifier.cjs (Part B)",
            "b2_code_identical_vuln_vs_fixed": True,
            "repeat_b2_policy": "single_shot_exit4_http409_no_extra_effect_no_rollback",
            "verdict": evaluated["verdict"],
            "reason": evaluated["reason"],
            "setup_errors": evaluated["setup_errors"],
            "assertions": evaluated["assertions"],
            "limitations": LIMITATION_STATEMENT,
            "cases": cases,
        }
        if report_path is not None:
            report_path.parent.mkdir(parents=True, exist_ok=True)
            report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
            report["report_path"] = str(report_path)
        return report


def self_check(*, require_live_backend: bool = False) -> dict[str, Any]:
    missing = run_checks(force_backend="none", report_path=None)
    infra_err = evaluate_matrix(
        {"case1_vuln_full": {"setup_error": "service_did_not_start"}},
        dynamic_req_id="req-d",
        replay_req_id="req-r",
    )
    contract_checks = {
        "missing_node_is_not_tried": (
            missing["verdict"] == "not_tried" and missing.get("reason") == "node_unavailable"
        ),
        "setup_error_is_error_not_refuted": (
            infra_err["verdict"] == "error" and infra_err.get("reason") == "setup_or_harness_error"
        ),
    }
    contract_ok = all(contract_checks.values())

    live = run_checks()
    live_executed = live["verdict"] != "not_tried"
    live_ok = (
        live_executed
        and live["verdict"] == "confirmed"
        and bool(live.get("assertions"))
        and all((live.get("assertions") or {}).values())
        and bool(live.get("report_path"))
        and Path(str(live.get("report_path"))).exists()
    )
    passed = (contract_ok and live_ok) if require_live_backend else (contract_ok and (live_ok if live_executed else True))
    return {
        "self_check": "PASS" if passed else "FAIL",
        "contract_checks": contract_checks,
        "live_executed": live_executed,
        "live_verdict": live["verdict"],
        "report_path": live.get("report_path"),
        "assertions": live.get("assertions") or {},
        "limitations": LIMITATION_STATEMENT,
        "pass": passed,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Two-process Node boundary lab with B as sole state writer.")
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--require-live-backend", action="store_true")
    parser.add_argument("--report-path", type=Path, default=DEFAULT_REPORT_PATH)
    args = parser.parse_args(argv)
    if args.self_check:
        res = self_check(require_live_backend=args.require_live_backend)
        print(json.dumps(res, indent=2, ensure_ascii=False))
        print(f"PASS={res['pass']}")
        return 0 if res["pass"] else 1
    rep = run_checks(report_path=args.report_path)
    print(json.dumps(rep, indent=2, ensure_ascii=False))
    return 0 if rep["verdict"] == "confirmed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
