"""email_phishing_forensics.py -- Pure-stdlib Email & Phishing Forensics Analyzer.

Deterministic, zero-weight static security analyzer for RFC 5322 email (`.eml`)
and MIME HTML web archive (`.mht`/`.mhtml`) artifacts using stdlib `email.policy.default`:
  - `email.auth.spf_dkim_dmarc_fail` (`high`, MITRE `T1566.001`)
  - `email.header.display_name_or_replyto_spoof` (`high`, MITRE `T1566.002`)
  - `email.body.phishing_link_or_homograph` (`high`, MITRE `T1566.002`)
  - `email.attachment.executable_or_double_ext` (`high`, MITRE `T1566.001`)

Zero hand-tuned weights, zero hardcoded TOOL_P90 floats, basename-only evidence (0 PII),
strictly offline with zero network I/O (`live_fetch=False` when inspecting body URLs).

Standalone CLI:
    python email_phishing_forensics.py [<email_path>] [--compact] [--self-check]
"""
from __future__ import annotations

import argparse
import email
import email.policy
import json
import re
import sys
import tempfile
import time
from collections.abc import Sequence
from email.utils import parseaddr
from pathlib import Path
from typing import Annotated, Any

import tools_re
import web_url_surface_analyzer
from models import Finding, FindingsDoc
from typed_graph import REG, Domain

__all__ = [
    "SCHEMA_VERSION",
    "TOOL_NAME",
    "analyze_email_artifact",
    "analyze_email_bytes",
    "audit_email_phishing",
    "classify_email_artifact",
    "main",
]

SCHEMA_VERSION = "rewb.email_phishing_forensics.v1"
TOOL_NAME = "email_phishing_forensics"

_MAX_READ_BYTES = 8 * 1024 * 1024
_MAX_URLS = 24

_AUTH_FAIL_RE = re.compile(r"\b(spf=(?:fail|softfail)|dkim=fail|dmarc=fail)\b", re.IGNORECASE)
_RCVD_SPF_FAIL_RE = re.compile(r"^\s*(fail|softfail)\b", re.IGNORECASE)
_RCVD_FROM_HOST_RE = re.compile(r"\bfrom\s+([A-Za-z0-9.-]+\.[A-Za-z]{2,})", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[A-Za-z0-9._:@%-]+(?:/[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]*)?", re.IGNORECASE)
_EMBEDDED_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})")

_PROTECTED_BRAND_DOMAINS: dict[str, frozenset[str]] = {
    "google": frozenset({"google.com", "gmail.com", "googlemail.com", "withgoogle.com", "youtube.com"}),
    "microsoft": frozenset({"microsoft.com", "outlook.com", "office.com", "office365.com", "live.com", "hotmail.com"}),
    "apple": frozenset({"apple.com", "icloud.com"}),
    "paypal": frozenset({"paypal.com"}),
    "amazon": frozenset({"amazon.com", "amazonses.com"}),
    "docusign": frozenset({"docusign.com", "docusign.net"}),
}

_TWO_LEVEL_SLDS = frozenset({
    "co.uk", "org.uk", "ac.uk", "gov.uk", "net.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "com.br", "com.cn", "co.in", "co.nz", "co.za",
    "com.sg", "com.hk", "com.mx", "com.tw", "com.vn",
})

_DANGEROUS_EXTS = frozenset({
    ".exe", ".scr", ".js", ".jse", ".vbs", ".vbe", ".iso", ".img", ".lnk",
    ".hta", ".bat", ".cmd", ".ps1", ".msi", ".dll", ".jar", ".com", ".pif",
})
_LURE_INNER_EXTS = frozenset({
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".png", ".jpg", ".zip",
})


def _safe_basename(path_or_name: str | Path) -> str:
    raw = str(path_or_name or "message.eml")
    base = Path(raw.replace("\\", "/")).name
    return base or "message.eml"


def _extract_domain(header_val: str | None) -> tuple[str, str]:
    """Return (display_name, lower_domain) from an RFC 5322 address header."""
    if not header_val:
        return "", ""
    display_name, addr = parseaddr(str(header_val))
    addr = addr.strip().lower()
    if "@" not in addr:
        return display_name.strip(), ""
    return display_name.strip(), addr.rsplit("@", 1)[1].strip("<> .")


def _registrable_domain(domain: str) -> str:
    """Return the registrable parent domain (e.g. `mail.example.org` -> `example.org`)."""
    clean = (domain or "").strip().lower().strip(".")
    parts = [p for p in clean.split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    tail2 = ".".join(parts[-2:])
    if tail2 in _TWO_LEVEL_SLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return tail2


def classify_email_artifact(path: str | Path, *, content: str | None = None) -> str:
    """Classify a file path/content into `'eml'`, `'mhtml'`, or `'not_email'`."""
    p = Path(str(path or ""))
    suffix = p.suffix.lower()
    if suffix == ".eml":
        return "eml"
    if suffix in (".mht", ".mhtml"):
        return "mhtml"

    text = content
    if text is None and p.is_file():
        try:
            text = p.read_bytes()[:16384].decode("latin-1", errors="ignore")
        except OSError:
            text = ""
    if text:
        head = text[:4096]
        has_from = re.search(r"^From:\s*.+", head, re.MULTILINE | re.IGNORECASE) is not None
        has_subj_or_mime = (
            re.search(r"^(?:Subject|MIME-Version|Message-ID):\s*.+", head, re.MULTILINE | re.IGNORECASE) is not None
        )
        if has_from and has_subj_or_mime:
            if re.search(r"^Content-Location:\s*.+", head, re.MULTILINE | re.IGNORECASE):
                return "mhtml"
            return "eml"
    return "not_email"


def _decide(findings: Sequence[dict[str, Any]]) -> str:
    if any(f.get("severity") == "high" for f in findings):
        return "block"
    if any(f.get("severity") == "medium" for f in findings):
        return "warn"
    return "allow"


def analyze_email_bytes(
    raw: bytes,
    *,
    kind: str = "eml",
    artifact_name: str = "message.eml",
) -> dict[str, Any]:
    """Run deterministic zero-weight email/phishing forensics on raw RFC 5322 bytes."""
    started = time.perf_counter()
    safe_name = _safe_basename(artifact_name)
    msg = email.message_from_bytes(raw[:_MAX_READ_BYTES], policy=email.policy.default)

    findings: list[dict[str, Any]] = []

    # 1. Authentication-Results & Received-SPF SPF/DKIM/DMARC failures
    auth_headers = [
        str(v)
        for h in ("Authentication-Results", "ARC-Authentication-Results")
        for v in (msg.get_all(h) or [])
    ]
    auth_fails_set = {m.group(1).lower() for hdr in auth_headers for m in _AUTH_FAIL_RE.finditer(hdr)}
    for rspf in msg.get_all("Received-SPF") or []:
        m_spf = _RCVD_SPF_FAIL_RE.search(str(rspf))
        if m_spf:
            auth_fails_set.add(f"spf={m_spf.group(1).lower()}")
    auth_fails = sorted(auth_fails_set)
    if auth_fails:
        findings.append({
            "rule": "email.auth.spf_dkim_dmarc_fail",
            "severity": "high",
            "mitre": ["T1566.001"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Email failed sender authentication checks: {', '.join(auth_fails)}.",
            "evidence": {"failed_checks": auth_fails},
        })

    # 2. Display-name / Reply-To / Return-Path domain spoof
    display_name, from_dom = _extract_domain(msg.get("From"))
    _, reply_dom = _extract_domain(msg.get("Reply-To"))
    _, return_dom = _extract_domain(msg.get("Return-Path"))
    is_mailing_list = bool(
        msg.get("List-Id")
        or msg.get("List-Unsubscribe")
        or msg.get("List-Post")
        or msg.get("X-Mailing-List")
        or msg.get("Mailing-List")
        or str(msg.get("Precedence") or "").strip().lower() in {"list", "bulk"}
    )

    spoof_reasons: list[str] = []
    if not (is_mailing_list and not auth_fails):
        if from_dom and reply_dom and _registrable_domain(reply_dom) != _registrable_domain(from_dom):
            spoof_reasons.append(f"reply_to_mismatch({from_dom}!={reply_dom})")
        if from_dom and return_dom and _registrable_domain(return_dom) != _registrable_domain(from_dom):
            spoof_reasons.append(f"return_path_mismatch({from_dom}!={return_dom})")
    if from_dom and display_name:
        emb = _EMBEDDED_EMAIL_RE.search(display_name)
        if emb and emb.group(1).lower() != from_dom:
            spoof_reasons.append(f"display_name_domain_spoof({emb.group(1).lower()}!={from_dom})")
    if from_dom and not is_mailing_list:
        _, msgid_dom = _extract_domain(msg.get("Message-ID"))
        msgid_reg = _registrable_domain(msgid_dom)
        from_reg = _registrable_domain(from_dom)
        subj_and_disp = f"{display_name} {msg.get('Subject') or ''}".lower()
        rcvd_list = [str(v) for v in (msg.get_all("Received") or [])]
        outer_rcvd_reg = ""
        if rcvd_list:
            m_rcvd = _RCVD_FROM_HOST_RE.search(rcvd_list[0])
            if m_rcvd:
                outer_rcvd_reg = _registrable_domain(m_rcvd.group(1))
        for brand_key, brand_doms in _PROTECTED_BRAND_DOMAINS.items():
            if (
                msgid_reg in brand_doms
                and re.search(rf"\b{re.escape(brand_key)}\b", subj_and_disp)
                and from_reg not in brand_doms
                and (not outer_rcvd_reg or outer_rcvd_reg not in brand_doms)
            ):
                spoof_reasons.append(f"forged_brand_msgid_relay({brand_key}:{from_reg}!={msgid_reg})")
                break
    if spoof_reasons:
        findings.append({
            "rule": "email.header.display_name_or_replyto_spoof",
            "severity": "high",
            "mitre": ["T1566.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Sender header spoofing detected: {', '.join(spoof_reasons)}.",
            "evidence": {"reasons": spoof_reasons},
        })

    # 3. Walk MIME parts: extract body URLs + inspect attachments
    body_chunks: list[str] = []
    attachments: list[str] = []
    suspicious_attachments: list[dict[str, Any]] = []

    for part in msg.walk():
        ctype = (part.get_content_type() or "").lower()
        disp = (part.get_content_disposition() or "").lower()
        fname = part.get_filename()
        if fname:
            base_fn = _safe_basename(fname)
            attachments.append(base_fn)
            suffixes = [s.lower() for s in Path(base_fn).suffixes]
            last_ext = suffixes[-1] if suffixes else ""
            is_exec = last_ext in _DANGEROUS_EXTS
            is_double_ext = len(suffixes) >= 2 and suffixes[-2] in _LURE_INNER_EXTS and is_exec
            if is_exec or is_double_ext:
                suspicious_attachments.append({
                    "filename": base_fn,
                    "extension": last_ext,
                    "double_ext": is_double_ext,
                })
        if disp != "attachment" and ctype in ("text/plain", "text/html"):
            try:
                payload = part.get_payload(decode=True)
                if isinstance(payload, bytes):
                    body_chunks.append(payload.decode("utf-8", errors="ignore"))
            except Exception:  # noqa: BLE001
                pass

    if suspicious_attachments:
        findings.append({
            "rule": "email.attachment.executable_or_double_ext",
            "severity": "high",
            "mitre": ["T1566.001"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Email carries {len(suspicious_attachments)} executable or double-extension attachment(s).",
            "evidence": {"attachments": suspicious_attachments[:8]},
        })

    # Extract unique URLs and inspect offline via web_url_surface_analyzer
    body_text = "\n".join(body_chunks)
    seen_urls: set[str] = set()
    urls: list[str] = []
    for raw_url in _URL_RE.findall(body_text):
        cleaned = raw_url.rstrip(".,;\"')>}")
        if cleaned and cleaned not in seen_urls:
            seen_urls.add(cleaned)
            urls.append(cleaned)
            if len(urls) >= _MAX_URLS:
                break

    flagged_urls: list[dict[str, Any]] = []
    for url in urls:
        u_res = web_url_surface_analyzer.inspect_url(url, live_fetch=False)
        u_rules = [f.get("rule") for f in (u_res.get("findings") or []) if f.get("rule")]
        if u_rules:
            flagged_urls.append({"rules": sorted(set(u_rules)), "decision": u_res.get("decision")})

    if flagged_urls:
        findings.append({
            "rule": "email.body.phishing_link_or_homograph",
            "severity": "high",
            "mitre": ["T1566.002"],
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "message": f"Email body contains {len(flagged_urls)} suspicious/phishing URL(s) flagged offline.",
            "evidence": {"flagged_url_count": len(flagged_urls), "url_findings": flagged_urls[:6]},
        })

    return {
        "schema": SCHEMA_VERSION,
        "schema_version": SCHEMA_VERSION,
        "tool": TOOL_NAME,
        "artifact": safe_name,
        "email_kind": kind,
        "url_count": len(urls),
        "attachment_count": len(attachments),
        "network_io": False,
        "findings": findings,
        "decision": _decide(findings),
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }


def analyze_email_artifact(path: str | Path) -> dict[str, Any]:
    """Classify and statically analyze an `.eml` or `.mhtml` file on disk (offline)."""
    started = time.perf_counter()
    p = Path(path)
    safe_name = _safe_basename(p)
    if not p.is_file():
        return {
            "schema": SCHEMA_VERSION,
            "schema_version": SCHEMA_VERSION,
            "tool": TOOL_NAME,
            "artifact": safe_name,
            "email_kind": "not_email",
            "url_count": 0,
            "attachment_count": 0,
            "network_io": False,
            "findings": [],
            "decision": "inconclusive",
            "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
        }
    raw = p.read_bytes()[:_MAX_READ_BYTES]
    kind = classify_email_artifact(p, content=raw[:16384].decode("latin-1", errors="ignore"))
    res = analyze_email_bytes(raw, kind=kind, artifact_name=safe_name)
    res["elapsed_ms"] = round((time.perf_counter() - started) * 1000.0, 3)
    return res


_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high"})


def _to_findings(raw_items: Any) -> list[Finding]:
    out: list[Finding] = []
    for item in raw_items or ():
        if not isinstance(item, dict):
            continue
        rule = str(item.get("rule") or "email.unknown").strip() or "email.unknown"
        raw_sev = str(item.get("severity") or "info").strip().lower()
        sev = "high" if raw_sev == "critical" else (raw_sev if raw_sev in _VALID_SEVERITIES else "info")
        msg = str(item.get("message") or "").strip() or f"{rule} matched"
        raw_ev = item.get("evidence")
        ev: dict[str, Any] = dict(raw_ev) if isinstance(raw_ev, dict) else {}
        if item.get("mitre") and "mitre" not in ev:
            ev["mitre"] = item["mitre"]
        out.append(Finding(rule=rule, severity=sev, message=msg, evidence=ev))
    return out


@REG.tool
def audit_email_phishing(
    f: Annotated[tools_re.ArtifactPath, Domain("eml")],
) -> Annotated[FindingsDoc, Domain("findings:email_phishing")]:
    """Offline static email & phishing forensics analyzer (`authority="format"`)."""
    report = analyze_email_artifact(str(f))
    return FindingsDoc(findings=_to_findings(report.get("findings")), authority="format")


tools_re.TOOL_P90["audit_email_phishing"] = None


def _run_self_check() -> dict[str, Any]:
    started = time.perf_counter()

    assert classify_email_artifact("alert.eml") == "eml"
    assert classify_email_artifact("page.mhtml") == "mhtml"
    assert classify_email_artifact("notes.txt", content="plain text") == "not_email"

    phish_eml = (
        b'From: "Billing <billing@example.com>" <notice@example.org>\r\n'
        b"To: user@example.com\r\n"
        b"Reply-To: collect@example.net\r\n"
        b"Return-Path: <bounce@example.net>\r\n"
        b"Authentication-Results: mx.example.com; spf=fail; dkim=fail; dmarc=fail\r\n"
        b"Subject: Urgent Invoice\r\n"
        b"MIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="B1"\r\n'
        b"\r\n"
        b"--B1\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Verify your account at https://xn--pple-43d.com/login immediately.\r\n"
        b"--B1\r\n"
        b"Content-Type: application/octet-stream\r\n"
        b'Content-Disposition: attachment; filename="invoice.pdf.exe"\r\n'
        b"\r\n"
        b"MZ"
        b"\r\n--B1--\r\n"
    )
    r_phish = analyze_email_bytes(phish_eml, kind="eml", artifact_name="phish.eml")
    phish_rules = sorted(f["rule"] for f in r_phish["findings"])
    expected_all_4 = [
        "email.attachment.executable_or_double_ext",
        "email.auth.spf_dkim_dmarc_fail",
        "email.body.phishing_link_or_homograph",
        "email.header.display_name_or_replyto_spoof",
    ]
    assert phish_rules == expected_all_4, phish_rules
    assert r_phish["decision"] == "block"

    clean_eml = (
        b"From: Support <support@example.org>\r\n"
        b"To: alice@example.com\r\n"
        b"Reply-To: support@example.org\r\n"
        b"Return-Path: <support@example.org>\r\n"
        b"Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"Subject: Weekly digest\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"Read release notes at https://example.org/docs.\r\n"
    )
    r_clean = analyze_email_bytes(clean_eml, kind="eml", artifact_name="clean.eml")
    assert r_clean["findings"] == [] and r_clean["decision"] == "allow", r_clean

    # Regression checks: subdomain Return-Path alignment, uppercase HTTPS://, inline text/html with filename=
    sub_rp_eml = (
        b"From: Support <support@example.org>\r\n"
        b"To: alice@example.com\r\n"
        b"Return-Path: <bounce@mail.example.org>\r\n"
        b"Authentication-Results: mx.example.com; spf=pass; dkim=pass; dmarc=pass\r\n"
        b"Subject: Aligned bounce\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/plain; charset=utf-8\r\n"
        b"\r\n"
        b"All good.\r\n"
    )
    r_sub = analyze_email_bytes(sub_rp_eml, kind="eml", artifact_name="aligned.eml")
    assert r_sub["findings"] == [] and r_sub["decision"] == "allow", r_sub

    inline_upper_eml = (
        b"From: Notice <notice@example.org>\r\n"
        b"To: bob@example.com\r\n"
        b"Subject: HTML inline\r\n"
        b"MIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n"
        b'Content-Disposition: inline; filename="body.html"\r\n'
        b"\r\n"
        b'<a href="HTTPS://XN--PPLE-43D.COM/login">Click</a>\r\n'
    )
    r_inline = analyze_email_bytes(inline_upper_eml, kind="eml", artifact_name="inline.eml")
    assert any(f["rule"] == "email.body.phishing_link_or_homograph" for f in r_inline["findings"]), r_inline

    assert "audit_email_phishing" in REG.nodes
    assert "audit_email_phishing" in tools_re.TOOL_P90
    with tempfile.TemporaryDirectory() as tmp_d:
        p_eml = Path(tmp_d) / "phish.eml"
        p_eml.write_bytes(phish_eml)
        doc = audit_email_phishing(tools_re.ArtifactPath(str(p_eml)))
        assert isinstance(doc, FindingsDoc) and getattr(doc, "authority", None) == "format"
        assert sorted(f.rule for f in doc.findings) == expected_all_4
        assert all(f.message and isinstance(f.evidence, dict) for f in doc.findings)

    payload = {
        "self_check": "PASS",
        "pass": True,
        "schema": SCHEMA_VERSION,
        "rules_verified": expected_all_4,
        "clean_findings": len(r_clean["findings"]),
        "network_io": False,
        "elapsed_ms": round((time.perf_counter() - started) * 1000.0, 3),
    }
    serialized = json.dumps(payload, sort_keys=True)
    payload["pii_clean"] = re.search(r"[A-Za-z]:[/\\]Users[/\\]", serialized) is None
    assert payload["pii_clean"] is True
    return payload


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description="Pure-stdlib Email & Phishing Forensics Analyzer (offline).",
    )
    parser.add_argument("path", nargs="?", help="Path to .eml or .mhtml artifact.")
    parser.add_argument("--compact", action="store_true", help="Emit compact single-line JSON.")
    parser.add_argument("--self-check", action="store_true", help="Run offline deterministic self-check.")
    opts = parser.parse_args(argv)

    if opts.self_check:
        report = _run_self_check()
    else:
        if not opts.path:
            parser.error("email artifact path is required unless --self-check is specified")
        report = analyze_email_artifact(opts.path)

    rendered = (
        json.dumps(report, ensure_ascii=False, separators=(",", ":")) + "\n"
        if opts.compact
        else json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    )
    sys.stdout.write(rendered)
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
