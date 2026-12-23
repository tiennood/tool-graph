"""mcp_installer.py -- One-command MCP server config installer & stdio verifier.

Generates standard ``mcpServers`` JSON configuration for MCP clients
(generic, antigravity, cursor, claude), safely merges ``toolgraph-sec`` into
existing config files without overwriting other servers, and verifies the live
``mcp_server_stdio.py`` server over real JSON-RPC 2.0 stdio frames.

Pure Python standard library only. Zero hardcoded user paths or PII.

    python mcp_installer.py [--client generic|antigravity|cursor|claude] [--print]
    python mcp_installer.py --client cursor --write path/to/mcp.json
    python mcp_installer.py --verify
    python mcp_installer.py --self-check
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

__all__ = [
    "EXPECTED_PROTOCOL_VERSION",
    "SERVER_KEY",
    "SUPPORTED_CLIENTS",
    "build_mcp_config",
    "install_mcp_config",
    "main",
    "verify_mcp_server",
]

SERVER_KEY = "toolgraph-sec"
SUPPORTED_CLIENTS: tuple[str, ...] = ("generic", "antigravity", "cursor", "claude")
EXPECTED_PROTOCOL_VERSION = "2024-11-05"

_REPO_ROOT = Path(__file__).resolve().parent
_SRC_DIR = _REPO_ROOT / "src"
_MCP_SERVER_SCRIPT = (
    _SRC_DIR / "toolgraph_sec" / "servers" / "mcp_server_stdio.py"
    if (_SRC_DIR / "toolgraph_sec" / "servers" / "mcp_server_stdio.py").is_file()
    else _REPO_ROOT / "toolgraph_sec" / "servers" / "mcp_server_stdio.py"
)


def _normalize_client(client: str) -> str:
    norm = str(client).strip().lower()
    if norm not in SUPPORTED_CLIENTS:
        raise ValueError(f"unsupported client {client!r}; expected one of {', '.join(SUPPORTED_CLIENTS)}")
    return norm


def build_mcp_config(
    client: str = "generic",
    *,
    python_exe: str | None = None,
) -> dict[str, Any]:
    """Return a standard ``mcpServers`` JSON dict invoking ``mcp_server_stdio``."""
    _normalize_client(client)
    exe = str(python_exe).strip() if python_exe else sys.executable
    if not exe:
        raise ValueError("python_exe must be a non-empty path")

    py_path = f"{_SRC_DIR}{os.pathsep}{_REPO_ROOT}" if _SRC_DIR.is_dir() else str(_REPO_ROOT)
    entry: dict[str, Any] = {
        "command": exe,
        "args": ["-m", "toolgraph_sec.servers.mcp_server_stdio"],
        "env": {
            "PYTHONUNBUFFERED": "1",
            "PYTHONPATH": py_path,
        },
    }
    return {"mcpServers": {SERVER_KEY: entry}}


def install_mcp_config(
    config_path: str | Path,
    client: str = "generic",
    *,
    python_exe: str | None = None,
) -> dict[str, Any]:
    """Safely merge ``toolgraph-sec`` into an existing or new MCP JSON config file."""
    client_norm = _normalize_client(client)
    target = Path(config_path)
    new_doc = build_mcp_config(client_norm, python_exe=python_exe)
    new_entry = new_doc["mcpServers"][SERVER_KEY]

    data: dict[str, Any] = {}
    if target.is_file():
        raw = target.read_text(encoding="utf-8").strip()
        if raw:
            try:
                loaded = json.loads(raw)
            except json.JSONDecodeError as exc:
                raise ValueError(f"existing config is not valid JSON: {exc}") from exc
            if not isinstance(loaded, dict):
                raise ValueError("existing config root must be a JSON object")
            data = loaded

    existing_servers = data.get("mcpServers")
    if existing_servers is None:
        servers: dict[str, Any] = {}
    elif isinstance(existing_servers, dict):
        servers = dict(existing_servers)
    else:
        raise ValueError("existing 'mcpServers' field must be a JSON object")

    existed_key = SERVER_KEY in servers
    servers[SERVER_KEY] = new_entry
    data["mcpServers"] = servers

    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(target.suffix + f".{os.getpid()}.tmp")
    try:
        tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, target)
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "ok": True,
        "client": client_norm,
        "config_path": str(target),
        "server_key": SERVER_KEY,
        "action": "updated" if existed_key else "added",
        "total_servers": len(servers),
        "preserved_servers": sorted(k for k in servers if k != SERVER_KEY),
        "config": data,
    }


def verify_mcp_server(
    timeout_s: float = 45.0,
    *,
    python_exe: str | None = None,
) -> dict[str, Any]:
    """Spawn ``mcp_server_stdio.py`` over stdio and verify initialize + tools/list."""
    if timeout_s <= 0:
        raise ValueError("timeout_s must be positive")
    if not _MCP_SERVER_SCRIPT.is_file():
        raise FileNotFoundError(f"MCP server script not found: {_MCP_SERVER_SCRIPT.name}")

    exe = str(python_exe).strip() if python_exe else sys.executable
    requests = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": EXPECTED_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "toolgraph-mcp-installer", "version": "1.0"},
            },
        },
        {
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
        },
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list",
            "params": {},
        },
    ]
    payload = "\n".join(json.dumps(req, ensure_ascii=False) for req in requests) + "\n"

    started = time.perf_counter()
    env = dict(os.environ)
    if _SRC_DIR.is_dir():
        prev_pp = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{_SRC_DIR}{os.pathsep}{prev_pp}" if prev_pp else str(_SRC_DIR)
    proc = subprocess.Popen(
        [exe, "-m", "toolgraph_sec.servers.mcp_server_stdio"],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        cwd=str(_REPO_ROOT),
        env=env,
    )

    errors: list[str] = []
    stdout_text = ""
    stderr_text = ""
    try:
        try:
            stdout_text, stderr_text = proc.communicate(input=payload, timeout=timeout_s)
        except subprocess.TimeoutExpired:
            errors.append(f"MCP server timed out after {timeout_s}s")
            proc.kill()
            try:
                stdout_text, stderr_text = proc.communicate(timeout=10.0)
            except subprocess.TimeoutExpired:
                pass
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)

    elapsed = round(time.perf_counter() - started, 3)

    responses: dict[Any, dict[str, Any]] = {}
    for raw_line in stdout_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        try:
            frame = json.loads(line)
        except json.JSONDecodeError as exc:
            errors.append(f"non-JSON stdout line: {exc}")
            continue
        if isinstance(frame, dict) and "id" in frame:
            responses[frame["id"]] = frame

    init_frame = responses.get(1)
    list_frame = responses.get(2)

    protocol_version: str | None = None
    capabilities: dict[str, Any] = {}
    server_info: dict[str, Any] = {}
    tool_names: list[str] = []

    if not isinstance(init_frame, dict) or not isinstance(init_frame.get("result"), dict):
        errors.append("missing or invalid initialize response")
    else:
        init_res = init_frame["result"]
        protocol_version = init_res.get("protocolVersion")
        if protocol_version != EXPECTED_PROTOCOL_VERSION:
            errors.append(
                f"unexpected protocolVersion: {protocol_version!r} != {EXPECTED_PROTOCOL_VERSION!r}"
            )
        caps = init_res.get("capabilities")
        if not isinstance(caps, dict) or "tools" not in caps:
            errors.append("initialize capabilities missing 'tools'")
        else:
            capabilities = caps
        if isinstance(init_res.get("serverInfo"), dict):
            server_info = init_res["serverInfo"]

    if not isinstance(list_frame, dict) or not isinstance(list_frame.get("result"), dict):
        errors.append("missing or invalid tools/list response")
    else:
        tools = list_frame["result"].get("tools")
        if not isinstance(tools, list) or len(tools) == 0:
            errors.append("tools/list returned empty or invalid tool list")
        else:
            tool_names = [str(t["name"]) for t in tools if isinstance(t, dict) and t.get("name")]
            if not tool_names:
                errors.append("tools/list entries missing tool names")

    if proc.returncode not in (0, None):
        errors.append(f"server exited with code {proc.returncode}")

    result: dict[str, Any] = {
        "ok": len(errors) == 0,
        "protocol_version": protocol_version,
        "server_info": server_info,
        "capabilities": capabilities,
        "tool_count": len(tool_names),
        "tools": tool_names,
        "elapsed_s": elapsed,
        "returncode": proc.returncode,
        "errors": errors,
    }
    if stderr_text.strip() and not result["ok"]:
        result["stderr"] = stderr_text.strip()[:500]
    return result


def _run_self_check() -> int:
    for client in SUPPORTED_CLIENTS:
        cfg = build_mcp_config(client)
        servers = cfg.get("mcpServers")
        if not isinstance(servers, dict) or SERVER_KEY not in servers:
            raise AssertionError(f"bad config for client {client!r}: {cfg}")
        entry = servers[SERVER_KEY]
        if not entry.get("command") or "-m" not in entry.get("args", []):
            raise AssertionError(f"bad server entry for {client!r}: {entry}")

    with tempfile.TemporaryDirectory(prefix="tg_mcp_install_") as tmpdir:
        cfg_path = Path(tmpdir) / "mcp_config.json"
        seed = {
            "theme": "dark",
            "mcpServers": {
                "existing-tool": {"command": "node", "args": ["server.js"]},
            },
        }
        cfg_path.write_text(json.dumps(seed, indent=2), encoding="utf-8")

        res1 = install_mcp_config(cfg_path, client="cursor")
        if not res1["ok"] or res1["action"] != "added" or res1["preserved_servers"] != ["existing-tool"]:
            raise AssertionError(f"first install merge failed: {res1}")

        on_disk = json.loads(cfg_path.read_text(encoding="utf-8"))
        if on_disk.get("theme") != "dark":
            raise AssertionError(f"top-level key lost on merge: {on_disk}")
        if set(on_disk["mcpServers"].keys()) != {"existing-tool", SERVER_KEY}:
            raise AssertionError(f"unexpected mcpServers keys: {on_disk['mcpServers']}")

        res2 = install_mcp_config(cfg_path, client="antigravity")
        if not res2["ok"] or res2["action"] != "updated" or res2["total_servers"] != 2:
            raise AssertionError(f"idempotent update failed: {res2}")

    ver = verify_mcp_server(timeout_s=45.0)
    if not ver["ok"] or ver["tool_count"] <= 0 or ver["protocol_version"] != EXPECTED_PROTOCOL_VERSION:
        raise AssertionError(f"live stdio verification failed: {ver}")

    sys.stdout.write(
        json.dumps(
            {
                "ok": True,
                "clients_checked": list(SUPPORTED_CLIENTS),
                "merge_preserved": True,
                "protocol_version": ver["protocol_version"],
                "tool_count": ver["tool_count"],
                "elapsed_s": ver["elapsed_s"],
            },
            ensure_ascii=False,
        )
        + "\n"
    )
    sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="mcp-install",
        description="Generate, merge, and verify MCP stdio configuration for toolgraph-sec.",
    )
    parser.add_argument(
        "--client",
        choices=SUPPORTED_CLIENTS,
        default="generic",
        help="Target MCP client format (default: generic).",
    )
    parser.add_argument(
        "--print",
        dest="do_print",
        action="store_true",
        help="Print the mcpServers JSON config to stdout.",
    )
    parser.add_argument(
        "--write",
        metavar="PATH",
        help="Safely merge toolgraph-sec into an existing or new MCP JSON config file.",
    )
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Spawn mcp_server_stdio.py over stdio and verify initialize + tools/list.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=10.0,
        help="Timeout in seconds for --verify (default: 10.0).",
    )
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="Run offline merge tests and live stdio MCP verification.",
    )
    opts = parser.parse_args(argv)

    if opts.self_check:
        return _run_self_check()

    if not (opts.do_print or opts.write or opts.verify):
        opts.do_print = True

    output: dict[str, Any] = {}
    ok = True

    if opts.write:
        res = install_mcp_config(opts.write, client=opts.client)
        output["install"] = res
        ok = ok and bool(res.get("ok"))

    if opts.do_print:
        cfg = build_mcp_config(opts.client)
        if not opts.write and not opts.verify:
            sys.stdout.write(json.dumps(cfg, indent=2, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 0
        output["config"] = cfg

    if opts.verify:
        ver = verify_mcp_server(timeout_s=opts.timeout)
        ok = ok and bool(ver.get("ok"))
        if not opts.write and not opts.do_print:
            sys.stdout.write(json.dumps(ver, indent=2, ensure_ascii=False) + "\n")
            sys.stdout.flush()
            return 0 if ok else 1
        output["verify"] = ver

    output["ok"] = ok
    sys.stdout.write(json.dumps(output, indent=2, ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
