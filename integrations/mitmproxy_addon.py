"""mitmproxy addon forwarding HTTP response payloads to toolgraph-sec /v1/proxy/scan.

Usage:
    TOOLGRAPH_URL=http://127.0.0.1:8765 TOOLGRAPH_TOKEN=<token> \
        mitmdump -s integrations/mitmproxy_addon.py
"""
from __future__ import annotations

import base64
import json
import os
import urllib.request

DAEMON_URL = os.environ.get("TOOLGRAPH_URL", "http://127.0.0.1:8765").rstrip("/")
DAEMON_TOKEN = os.environ.get("TOOLGRAPH_TOKEN", "")


def response(flow) -> None:  # type: ignore[no-untyped-def]
    body = flow.response.raw_content if flow.response else b""
    if not body or len(body) > 16 * 1024 * 1024:
        return
    filename = flow.request.path.split("?", 1)[0].rsplit("/", 1)[-1] or "payload.bin"
    payload = json.dumps({
        "filename": filename,
        "content_b64": base64.b64encode(body).decode("ascii"),
    }).encode("utf-8")
    req = urllib.request.Request(
        f"{DAEMON_URL}/v1/proxy/scan",
        data=payload,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {DAEMON_TOKEN}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10.0) as resp:
            decision = json.loads(resp.read().decode("utf-8"))
        for k, v in decision.get("headers", {}).items():
            flow.response.headers[k] = v
        if not decision.get("allowed", True):
            flow.response.status_code = 403
            flow.response.text = json.dumps({
                "blocked_by": "toolgraph-sec",
                "reasons": decision.get("reasons", []),
            })
    except Exception:  # noqa: BLE001
        pass
