"""VMOSCloud ARM64 cloud-phone provider adapter for tool-graph.

Credentials stay outside the repository: environment variables
``VMOSCLOUD_ACCESS_KEY`` / ``VMOSCLOUD_SECRET_KEY`` win over
``~/.vmoscloud/config.json`` (mode 0600). No key is ever printed by this CLI.

VMOSCloud OpenAPI signing (V2, per ealmfr7/vmoscloud-api):
    X-Access-Key: <access key>
    X-Timestamp:  <unix seconds>
    X-Sign:       sha256(secret_key + timestamp + path + body_or_query)
For POST (all endpoints used here): ``body_or_query`` is compact JSON with
``separators=(",", ":")`` and ``ensure_ascii=False``.

Usage:
    python integrations/vmoscloud_cloudphone.py devices
    python integrations/vmoscloud_cloudphone.py adb-info --pad <PADCODE>
    python integrations/vmoscloud_cloudphone.py tunnel --pad <PADCODE>
    python integrations/vmoscloud_cloudphone.py adb --pad <PADCODE> -- shell getprop ro.product.cpu.abi
    python integrations/vmoscloud_cloudphone.py push --pad <PADCODE> --local <file> --remote /data/local/tmp/<name>

See docs/VMOSCLOUD_CLOUDPHONE_WORKFLOW.md for the full verified runbook.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import shutil
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

BASE_URL = "https://api.vmoscloud.com"
STATE_DIR = Path.home() / ".vmoscloud"
CONFIG_PATH = STATE_DIR / "config.json"

# Named OpenAPI endpoints used by the cloud-phone workflow. Catalog provenance:
# ealmfr7/vmoscloud-api src/vmoscloud_api/endpoints/{devices,apps,accounts}.json.
ENDPOINTS: dict[str, str] = {
    "devices": "/vcpcloud/api/padApi/userPadList",
    "device_info": "/vcpcloud/api/padApi/padInfo",
    "groups": "/vcpcloud/api/padApi/infos",
    "get_adb": "/vcpcloud/api/padApi/adb",
    "enable_adb": "/vcpcloud/api/padApi/openOnlineAdb",
    "screenshot": "/vcpcloud/api/padApi/screenshot",
    "installed_apps": "/vcpcloud/api/padApi/listInstalledApp",
    "adb_cmd_async": "/vcpcloud/api/padApi/asyncCmd",
    "restart": "/vcpcloud/api/padApi/restart",
}

DESTRUCTIVE_ENDPOINTS = frozenset({"restart", "reset_devices", "replace_device"})


class VMOSError(RuntimeError):
    """VMOSCloud API or transport error."""


def load_credentials() -> tuple[str, str, str]:
    """Return (access_key, secret_key, base_url) without ever logging them."""
    access = os.environ.get("VMOSCLOUD_ACCESS_KEY", "")
    secret = os.environ.get("VMOSCLOUD_SECRET_KEY", "")
    base = os.environ.get("VMOSCLOUD_BASE_URL", "")
    if CONFIG_PATH.exists():
        try:
            saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8-sig"))
        except (OSError, json.JSONDecodeError) as exc:
            raise VMOSError(f"cannot read {CONFIG_PATH.name}: {exc}") from exc
        access = access or str(saved.get("access_key", ""))
        secret = secret or str(saved.get("secret_key", ""))
        base = base or str(saved.get("base_url", ""))
    if not access or not secret:
        raise VMOSError(
            "missing VMOSCloud credentials: set VMOSCLOUD_ACCESS_KEY/VMOSCLOUD_SECRET_KEY "
            f"or create {CONFIG_PATH} with access_key/secret_key"
        )
    return access, secret, (base or BASE_URL).rstrip("/")


def sign_request(secret_key: str, timestamp: str, path: str, body_or_query: str) -> str:
    """VMOSCloud V2 signature: sha256(secret + timestamp + path + body_or_query)."""
    return hashlib.sha256(f"{secret_key}{timestamp}{path}{body_or_query}".encode()).hexdigest()


def build_request(
    access_key: str, secret_key: str, path: str, params: dict[str, Any] | None, timestamp: str
) -> tuple[bytes, dict[str, str]]:
    body = json.dumps(params or {}, ensure_ascii=False, separators=(",", ":"))
    headers = {
        "X-Access-Key": access_key,
        "X-Timestamp": timestamp,
        "X-Sign": sign_request(secret_key, timestamp, path, body),
        "Content-Type": "application/json",
    }
    return body.encode("utf-8"), headers


def call(
    name_or_path: str,
    params: dict[str, Any] | None = None,
    *,
    confirm: bool = False,
    transport: Any | None = None,
) -> Any:
    """Call a named endpoint (or a raw /vcpcloud/... path) and return ``data``."""
    if name_or_path in DESTRUCTIVE_ENDPOINTS and not confirm:
        raise VMOSError(f"{name_or_path} is destructive; pass confirm=True to run it")
    path = ENDPOINTS.get(name_or_path, name_or_path)
    if not path.startswith("/vcpcloud/"):
        raise VMOSError(f"unknown endpoint {name_or_path!r}")
    access_key, secret_key, base = load_credentials()
    timestamp = str(int(time.time()))
    body, headers = build_request(access_key, secret_key, path, params, timestamp)
    url = base + path
    if transport is not None:
        payload = transport("POST", url, headers, body)
    else:
        request = urllib.request.Request(url, data=body, headers=headers, method="POST")
        try:
            with urllib.request.urlopen(request, timeout=25) as response:
                payload = response.read()
        except urllib.error.HTTPError as exc:
            raise VMOSError(f"POST {path}: HTTP {exc.code}") from exc
        except OSError as exc:
            raise VMOSError(f"POST {path}: {exc}") from exc
    if isinstance(payload, bytes):
        payload = payload.decode("utf-8", errors="replace")
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError as exc:
        raise VMOSError(f"POST {path}: non-JSON response") from exc
    code = parsed.get("code") if isinstance(parsed, dict) else None
    if code not in (None, 200, "200"):
        raise VMOSError(f"POST {path}: code={code} msg={parsed.get('msg', 'request failed')}")
    return parsed.get("data", parsed) if isinstance(parsed, dict) else parsed


def _state_path(pad: str, suffix: str) -> Path:
    STATE_DIR.mkdir(parents=True, exist_ok=True)
    return STATE_DIR / f"{pad}.{suffix}.json"


def _sanitize_adb_info(info: dict[str, Any]) -> dict[str, Any]:
    """Drop the SSH password before printing or persisting metadata."""
    return {k: v for k, v in info.items() if k != "key"}


def save_adb_info(pad: str, info: dict[str, Any]) -> Path:
    """Persist full ADB info (including SSH password) with mode 0600 outside the repo."""
    target = _state_path(pad, "adb")
    target.write_text(json.dumps(info, ensure_ascii=False), encoding="utf-8")
    try:
        target.chmod(0o600)
    except OSError:
        pass
    return target


def load_adb_info(pad: str) -> dict[str, Any] | None:
    target = _state_path(pad, "adb")
    if not target.exists():
        return None
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def parse_ssh_command(command: str) -> dict[str, Any]:
    """Parse ``ssh [-o...] user@host [-p N] [-L lport:rhost:rport] [-Nf]``."""
    parts = command.split()
    host_token = next((p for p in parts if "@" in p), "")
    if not host_token:
        raise VMOSError("SSH command has no user@host")
    user, host = host_token.split("@", 1)
    port = int(parts[parts.index("-p") + 1]) if "-p" in parts else 22
    local_port = remote_host = None
    remote_port = 0
    if "-L" in parts:
        spec = parts[parts.index("-L") + 1]
        local_port_s, rest = spec.split(":", 1)
        remote_host, remote_port_s = rest.rsplit(":", 1)
        local_port, remote_port = int(local_port_s), int(remote_port_s)
    return {
        "user": user,
        "host": host,
        "port": port,
        "local_port": local_port,
        "remote_host": remote_host,
        "remote_port": remote_port,
    }


def request_adb_info(pad: str, *, enable: bool = True, expire_minutes: int = 2880) -> dict[str, Any]:
    info = call("get_adb", {"padCode": pad, "enable": enable, "expireMinutes": expire_minutes})
    if not isinstance(info, dict) or not info.get("command"):
        raise VMOSError("get_adb returned no SSH command")
    save_adb_info(pad, info)
    return info


def _pipe_sockets(client_sock: socket.socket, channel: Any) -> None:
    try:
        while True:
            readable, _, _ = select.select([client_sock, channel], [], [], 1.0)
            if client_sock in readable:
                data = client_sock.recv(65536)
                if not data:
                    break
                channel.sendall(data)
            if channel in readable:
                data = channel.recv(65536)
                if not data:
                    break
                client_sock.sendall(data)
    except (OSError, EOFError):
        pass
    finally:
        channel.close()
        client_sock.close()


def open_tunnel(pad: str, info: dict[str, Any], *, host: str = "127.0.0.1") -> None:
    """Forward localhost:<LocalPort> to the phone's ADB port through VMOS's SSH gateway."""
    try:
        import paramiko  # type: ignore[import-untyped]
    except ImportError as exc:
        raise VMOSError("paramiko is required for `tunnel` (pip install paramiko)") from exc
    parsed = parse_ssh_command(info["command"])
    if not parsed["local_port"]:
        raise VMOSError("SSH command has no -L forward")
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(
        parsed["host"],
        port=parsed["port"],
        username=parsed["user"],
        password=info.get("key", ""),
        timeout=15,
        banner_timeout=15,
        allow_agent=False,
        look_for_keys=False,
    )
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((host, parsed["local_port"]))
    server.listen(16)
    pid_file = _state_path(pad, "tunnel")
    pid_file.write_text(json.dumps({"pid": os.getpid(), "local_port": parsed["local_port"], "pad": pad}), encoding="utf-8")
    print(
        f"tunnel ready: {host}:{parsed['local_port']} -> {parsed['remote_host']}:{parsed['remote_port']} "
        f"via {parsed['host']}:{parsed['port']} (pid {os.getpid()})",
        flush=True,
    )
    try:
        while True:
            conn, _ = server.accept()
            try:
                channel = client.get_transport().open_channel(
                    "direct-tcpip",
                    (parsed["remote_host"], parsed["remote_port"]),
                    ("127.0.0.1", parsed["local_port"]),
                    timeout=10,
                )
            except Exception as exc:  # noqa: BLE001 - keep tunnel alive for transient channel errors
                print(f"forward error: {exc}", flush=True)
                conn.close()
                continue
            threading.Thread(target=_pipe_sockets, args=(conn, channel), daemon=True).start()
    except KeyboardInterrupt:
        print("tunnel stopped", flush=True)
    finally:
        server.close()
        client.close()


def _find_adb() -> str:
    adb = shutil.which("adb") or shutil.which("adb.exe")
    if not adb:
        raise VMOSError("adb not found in PATH")
    return adb


def adb_connect(pad: str, info: dict[str, Any]) -> str:
    """Connect local ADB to the tunnel port and return the serial ``localhost:<port>``."""
    parsed = parse_ssh_command(info["command"])
    if not parsed["local_port"]:
        raise VMOSError("ADB info has no local forward port")
    serial = f"localhost:{parsed['local_port']}"
    adb = _find_adb()
    subprocess.run([adb, "disconnect", serial], check=False, capture_output=True, timeout=15)
    result = subprocess.run([adb, "connect", serial], check=False, capture_output=True, text=True, timeout=20)
    if "connected" not in (result.stdout + result.stderr).lower():
        raise VMOSError(f"adb connect failed: {(result.stdout + result.stderr).strip()}")
    return serial


def _find_plink() -> str | None:
    for candidate in (
        shutil.which("plink") or shutil.which("plink.exe"),
        str(Path.home() / ".vmoscloud" / "bin" / "plink.exe"),
    ):
        if candidate and Path(candidate).is_file():
            return candidate
    return None


def cmd_devices(_args: argparse.Namespace) -> int:
    data = call("devices", {"page": 1, "pageSize": 100})
    rows = data.get("data", []) if isinstance(data, dict) else data
    for row in rows or []:
        print(
            json.dumps(
                {
                    "padCode": row.get("padCode"),
                    "displayName": row.get("displayName"),
                    "androidVersion": row.get("androidVersion"),
                    "status": row.get("status"),
                    "authorizeStatus": row.get("authorizeStatus"),
                },
                ensure_ascii=False,
            )
        )
    if not rows:
        print("no cloud phones on this account")
    return 0


def cmd_adb_info(args: argparse.Namespace) -> int:
    info = request_adb_info(args.pad, enable=True, expire_minutes=args.expire_minutes)
    safe = _sanitize_adb_info(info)
    safe["ssh_command"] = info.get("command")
    safe["adb_command"] = info.get("adb")
    safe["ssh_password_saved_to"] = str(_state_path(args.pad, "adb").name)
    print(json.dumps(safe, ensure_ascii=False, indent=2))
    return 0


def cmd_tunnel(args: argparse.Namespace) -> int:
    info = load_adb_info(args.pad) if not args.refresh else None
    if info is None:
        info = request_adb_info(args.pad)
    open_tunnel(args.pad, info)
    return 0


def cmd_adb(args: argparse.Namespace) -> int:
    if not args.command:
        print("usage: vmoscloud_cloudphone.py adb --pad <PADCODE> -- <adb args...>", file=sys.stderr)
        return 2
    info = load_adb_info(args.pad)
    if info is None or args.refresh:
        info = request_adb_info(args.pad)
    serial = adb_connect(args.pad, info)
    result = subprocess.run([_find_adb(), "-s", serial, *args.command], check=False)
    return result.returncode


def cmd_push(args: argparse.Namespace) -> int:
    info = load_adb_info(args.pad) or request_adb_info(args.pad)
    serial = adb_connect(args.pad, info)
    result = subprocess.run([_find_adb(), "-s", serial, "push", args.local, args.remote], check=False)
    return result.returncode


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VMOSCloud ARM64 cloud phone adapter (signed OpenAPI + ADB tunnel)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("devices", help="list cloud phones on the account").set_defaults(func=cmd_devices)

    p_info = sub.add_parser("adb-info", help="request ADB/SSH info, save full info outside repo, print sanitized view")
    p_info.add_argument("--pad", required=True, help="cloud phone padCode")
    p_info.add_argument("--expire-minutes", type=int, default=2880)
    p_info.set_defaults(func=cmd_adb_info)

    p_tun = sub.add_parser("tunnel", help="run SSH loopback tunnel to the phone ADB port (foreground)")
    p_tun.add_argument("--pad", required=True)
    p_tun.add_argument("--refresh", action="store_true", help="request fresh ADB info first")
    p_tun.set_defaults(func=cmd_tunnel)

    p_adb = sub.add_parser("adb", help="connect ADB and run a command on the phone")
    p_adb.add_argument("--pad", required=True)
    p_adb.add_argument("--refresh", action="store_true")
    p_adb.add_argument("command", nargs=argparse.REMAINDER)
    p_adb.set_defaults(func=cmd_adb)

    p_push = sub.add_parser("push", help="adb push a local file to the phone")
    p_push.add_argument("--pad", required=True)
    p_push.add_argument("--local", required=True)
    p_push.add_argument("--remote", required=True)
    p_push.set_defaults(func=cmd_push)

    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except VMOSError as exc:
        print(f"vmoscloud error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
