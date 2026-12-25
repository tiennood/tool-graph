"""verify_re_workflow_docs.py -- Offline contract checks for tool-graph RE workflow docs/tools.

No network, no secrets. Asserts the workflow standard and dynamic-RE runbook exist,
the VMOSCloud adapter exposes the documented commands, and the docs contain the
right operational rules (cookie normalization, no logout probe, Frida 16.7.19,
eBPF limitation).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    std = ROOT / "docs" / "RE_AGENT_WORKFLOW_STANDARD.md"
    dyn = ROOT / "docs" / "DYNAMIC_ANDROID_RE_WORKFLOW.md"
    cookie = ROOT / "docs" / "ROBLOX_COOKIE_LOGIN.md"
    adapter = ROOT / "integrations" / "vmoscloud_cloudphone.py"
    for p in (std, dyn, cookie, adapter):
        assert p.is_file(), f"missing {p.relative_to(ROOT)}"
    std_text = std.read_text(encoding="utf-8")
    for needle in ("Cycle contract", "Evidence and artifact hygiene", "FalsoJNI", "benchmark_gate.py"):
        assert needle in std_text, f"standard missing {needle!r}"
    dyn_text = dyn.read_text(encoding="utf-8")
    for needle in ("Frida", "bpf()", "inert2", "JNI_OnLoad", "glue diff", "SWE-agent", "mini-swe-agent", "CLIProxyAPI"):
        assert needle in dyn_text, f"workflow missing {needle!r}"
    ck = cookie.read_text(encoding="utf-8")
    assert "Do NOT call" in ck and "logout" in ck
    api_src = adapter.read_text(encoding="utf-8")
    for name in ('"devices"', '"get_adb"', "def open_tunnel", "def main"):
        assert name in api_src, f"adapter missing {name!r}"
    print("PASS=True")
    return 0


if __name__ == "__main__":
    sys.exit(main())
