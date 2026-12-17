"""adb_frida_dynamic_bridge.py -- Layer 9 ADB + Frida Dynamic Runtime Instrumentation Bridge.

Provides CI-safe, generic discovery of `adb` (`REWB_ADB_BIN` -> `shutil.which("adb")`)
and `frida` (`import frida` or `shutil.which("frida")`), an embedded non-destructive
read-only Frida JS probe (`FRIDA_RUNTIME_PROBE_JS`) hooking `dlopen`,
`android_dlopen_ext`, `mprotect(PROT_EXEC)`, `DexClassLoader`, and `SSL_write`,
and a deterministic zero-weight trace event parser (`parse_runtime_trace_events`).

Gracefully degrades (`available=False`, `status="skipped_no_device"` or
`"skipped_no_frida"`) when no device/emulator or binary is present.
Zero third-party dependencies required, zero hand-tuned weights, zero PII.

    python adb_frida_dynamic_bridge.py [<apk_or_trace.json>] [--package PKG] [--self-check]
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import logging
import os
import re
import shutil
import subprocess
import time
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

__all__ = [
    "DEFAULT_ALLOWLIST_SUFFIXES",
    "FRIDA_RUNTIME_PROBE_JS",
    "SCHEMA_VERSION",
    "discover_adb_binary",
    "discover_emulators",
    "discover_frida",
    "list_adb_devices",
    "main",
    "parse_proc_maps_snapshot",
    "parse_runtime_trace_events",
    "run_dynamic_frida_probe",
]

SCHEMA_VERSION = "rewb.adb_frida_dynamic.v1"

DEFAULT_ALLOWLIST_SUFFIXES: tuple[str, ...] = (
    "localhost",
    "127.0.0.1",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "android.com",
    "gvt1.com",
    "cloudflare.com",
    "apple.com",
)

_WRITABLE_STAGING_MARKERS: tuple[str, ...] = (
    "/data/local/tmp/",
    "/data/user/",
    "/data/data/",
    "/cache/",
    "/sdcard/",
    "code_cache/",
    "/files/",
)

_HOST_HEADER_RE = re.compile(r"(?im)^host:\s*([a-z0-9._-]+(?::\d+)?)\s*$")
_URL_RE = re.compile(r"https?://([a-z0-9._-]+)(?::\d+)?(?:/[^\s'\"]*)?", re.IGNORECASE)

FRIDA_RUNTIME_PROBE_JS = r"""
'use strict';
(function () {
  var PROT_EXEC = 0x4;
  var PROT_WRITE = 0x2;

  function emit(obj) {
    try {
      obj.ts_ms = Date.now();
      send(obj);
    } catch (_e) {}
  }

  function hookDlopen(symName) {
    var addr = Module.findExportByName(null, symName);
    if (!addr) return;
    Interceptor.attach(addr, {
      onEnter: function (args) {
        var p = args[0].isNull() ? "" : args[0].readUtf8String();
        if (p) {
          emit({event: "so_load", hook: symName, path: p});
        }
      }
    });
  }

  hookDlopen("dlopen");
  hookDlopen("android_dlopen_ext");

  var mprotectAddr = Module.findExportByName(null, "mprotect");
  if (mprotectAddr) {
    Interceptor.attach(mprotectAddr, {
      onEnter: function (args) {
        var prot = args[2].toInt32();
        if ((prot & PROT_EXEC) !== 0) {
          emit({
            event: "rwx_mprotect",
            hook: "mprotect",
            addr: args[0].toString(),
            size: args[1].toInt32(),
            prot: prot,
            prot_exec: true,
            prot_rwx: (prot & (PROT_WRITE | PROT_EXEC)) === (PROT_WRITE | PROT_EXEC)
          });
        }
      }
    });
  }

  var sslWriteAddr = Module.findExportByName(null, "SSL_write");
  if (sslWriteAddr) {
    Interceptor.attach(sslWriteAddr, {
      onEnter: function (args) {
        var n = args[2].toInt32();
        if (n > 0 && !args[1].isNull()) {
          var cap = Math.min(n, 512);
          var preview = "";
          try {
            preview = args[1].readUtf8String(cap) || "";
          } catch (_e) {}
          if (preview) {
            emit({event: "ssl_write", hook: "SSL_write", length: n, payload_preview: preview});
          }
        }
      }
    });
  }

  if (typeof Java !== "undefined" && Java.available) {
    Java.perform(function () {
      try {
        var DexClassLoader = Java.use("dalvik.system.DexClassLoader");
        DexClassLoader.$init.overload(
          "java.lang.String",
          "java.lang.String",
          "java.lang.String",
          "java.lang.ClassLoader"
        ).implementation = function (dexPath, optDir, libPath, parent) {
          emit({event: "dex_load", hook: "DexClassLoader", path: String(dexPath || "")});
          return this.$init(dexPath, optDir, libPath, parent);
        };
      } catch (_e) {}
    });
  }
})();
""".strip()


def _safe_basename(raw: str | Path | None) -> str:
    if raw is None:
        return "artifact"
    norm = str(raw).replace("\\", "/")
    name = norm.rsplit("/", 1)[-1].strip()
    return name or "artifact"


def discover_adb_binary() -> str | None:
    """Resolve `adb` binary path via `REWB_ADB_BIN` env var or `PATH`."""
    override = os.environ.get("REWB_ADB_BIN")
    if override:
        p = Path(override)
        if p.is_file():
            return str(p)
    return shutil.which("adb")


def discover_frida() -> dict[str, Any]:
    """Check availability of Python `frida` module and `frida` CLI without importing eagerly."""
    has_mod = importlib.util.find_spec("frida") is not None
    cli = shutil.which("frida")
    return {
        "available": has_mod or (cli is not None),
        "python_module": has_mod,
        "cli_path": cli,
    }


def _discover_emulator_binary() -> str | None:
    override = os.environ.get("REWB_ANDROID_EMULATOR_BIN")
    if override:
        p = Path(override)
        if p.is_file():
            return str(p)
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        sdk_emu = Path(local_app) / "Android" / "Sdk" / "emulator" / "emulator.exe"
        if sdk_emu.is_file():
            return str(sdk_emu)
    return shutil.which("emulator")


def _discover_ldplayer_console() -> str | None:
    override = os.environ.get("REWB_LDPLAYER_CONSOLE")
    if override:
        p = Path(override)
        if p.is_file():
            return str(p)
    if os.name == "nt":
        default_ld = Path("C:/LDPlayer/LDPlayer9/dnconsole.exe")
        if default_ld.is_file():
            return str(default_ld)
    return shutil.which("dnconsole")


def discover_emulators() -> dict[str, Any]:
    """Discover local Android AVDs & LDPlayer availability (zero host paths in output)."""
    avds: list[str] = []
    avd_dir = Path.home() / ".android" / "avd"
    if avd_dir.is_dir():
        try:
            avds = sorted(p.stem for p in avd_dir.glob("*.ini") if p.is_file())
        except OSError:
            avds = []
    emu_bin = _discover_emulator_binary()
    ld_bin = _discover_ldplayer_console()
    return {
        "schema_version": SCHEMA_VERSION,
        "avds": avds,
        "avd_emulator_bin": emu_bin is not None,
        "ldplayer_available": ld_bin is not None,
    }


def list_adb_devices(*, timeout_s: float = 5.0) -> dict[str, Any]:
    """List connected ADB devices/emulators; gracefully returns `available=False` when absent."""
    adb_bin = discover_adb_binary()
    if not adb_bin:
        return {
            "schema_version": SCHEMA_VERSION,
            "available": False,
            "devices": [],
            "online_count": 0,
            "status": "adb_not_found",
        }
    try:
        proc = subprocess.run(
            [adb_bin, "devices"],
            capture_output=True,
            text=True,
            timeout=max(1.0, float(timeout_s)),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return {
            "schema_version": SCHEMA_VERSION,
            "available": False,
            "devices": [],
            "online_count": 0,
            "status": f"adb_error:{type(exc).__name__}",
        }

    devices: list[dict[str, str]] = []
    for raw_line in proc.stdout.splitlines():
        line = raw_line.strip()
        if not line or line.lower().startswith("list of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) >= 2:
            devices.append({"serial": parts[0], "state": parts[1]})

    online = sum(1 for d in devices if d["state"] == "device")
    return {
        "schema_version": SCHEMA_VERSION,
        "available": True,
        "devices": devices,
        "online_count": online,
        "status": "ok" if proc.returncode == 0 else f"adb_rc_{proc.returncode}",
    }


def _extract_host(event: Mapping[str, Any]) -> str | None:
    for key in ("host", "endpoint", "url"):
        val = event.get(key)
        if isinstance(val, str) and val.strip():
            text = val.strip()
            if "://" in text:
                host = urlparse(text).hostname
                if host:
                    return host.lower()
            return text.split(":", 1)[0].split("/", 1)[0].lower()

    preview = event.get("payload_preview")
    if isinstance(preview, str) and preview:
        m = _HOST_HEADER_RE.search(preview)
        if m:
            return m.group(1).split(":", 1)[0].lower()
        m2 = _URL_RE.search(preview)
        if m2:
            return m2.group(1).lower()
    return None


def _is_allowlisted_host(host: str, allowlist: Sequence[str]) -> bool:
    h = host.strip().lower().rstrip(".")
    if not h:
        return True
    for suffix in allowlist:
        s = suffix.strip().lower().rstrip(".")
        if h == s or h.endswith("." + s):
            return True
    return False


_SUSPICIOUS_MAP_SO_TOKENS: tuple[str, ...] = (
    "trampoline",
    "frida",
    "dobby",
    "substrate",
    "xposed",
    "andhook",
    "inlinehook",
    "plthook",
    "zygisk",
    "injector",
)

_PROC_MAPS_LINE_RE = re.compile(
    r"^\s*([0-9a-fA-F]+)-([0-9a-fA-F]+)\s+([rwxps-]{4})\s+[0-9a-fA-F]+\s+[0-9a-fA-F]+:[0-9a-fA-F]+\s+\d+(?:\s+(.*))?$"
)


def _staging_marker(path_text: str) -> str | None:
    norm = path_text.replace("\\", "/").lower()
    for marker in _WRITABLE_STAGING_MARKERS:
        if marker in norm:
            return marker.strip("/")
    if "/data/app/" in norm:
        base = _safe_basename(norm).lower()
        if any(tok in base for tok in _SUSPICIOUS_MAP_SO_TOKENS):
            return "data/app/suspicious_so"
    return None


def parse_proc_maps_snapshot(maps_text: str) -> list[dict[str, Any]]:
    """Parse Linux `/proc/<pid>/maps` text into trace events for `parse_runtime_trace_events`."""
    if not isinstance(maps_text, str) or not maps_text.strip():
        return []
    events: list[dict[str, Any]] = []
    for raw_line in maps_text.splitlines():
        m = _PROC_MAPS_LINE_RE.match(raw_line)
        if not m:
            continue
        start = int(m.group(1), 16)
        end = int(m.group(2), 16)
        perms = m.group(3)
        pathname = (m.group(4) or "").strip()
        size = max(0, end - start)

        is_anon = (
            not pathname
            or pathname.startswith("[anon")
            or pathname.startswith("/dev/zero")
            or pathname.startswith("memfd:")
            or pathname == "[stack]"
        )
        if "rwx" in perms and is_anon:
            events.append({
                "event": "rwx_mprotect",
                "hook": "proc_maps",
                "addr": f"0x{start:x}",
                "size": size,
                "prot": 7,
                "prot_exec": True,
                "prot_rwx": True,
                "mapping": pathname or "[anon]",
            })
            continue

        if pathname and not pathname.startswith(("/system/", "/apex/", "/vendor/", "[")):
            low = pathname.lower()
            marker = _staging_marker(pathname)
            if marker is not None and (low.endswith((".so", ".dex", ".odex", ".vdex", ".apk")) or "trampoline" in low):
                ev_kind = "dex_load" if low.endswith((".dex", ".odex", ".vdex", ".apk")) else "so_load"
                events.append({
                    "event": ev_kind,
                    "hook": "proc_maps",
                    "path": pathname,
                    "perms": perms,
                })
    return events


def parse_runtime_trace_events(
    events: Sequence[Mapping[str, Any]],
    *,
    allowlist_hosts: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Deterministically parse Frida runtime JSON events into zero-weight high findings."""
    allowlist = tuple(allowlist_hosts) if allowlist_hosts is not None else DEFAULT_ALLOWLIST_SUFFIXES
    rwx_hits: list[dict[str, Any]] = []
    dyn_loads: list[dict[str, Any]] = []
    c2_hosts: list[str] = []
    seen_c2: set[str] = set()

    for raw in events:
        if not isinstance(raw, Mapping):
            continue
        hook = str(raw.get("hook") or "").strip()
        ev_type = str(raw.get("event") or "").strip().lower()

        # 1. Runtime mprotect(PROT_EXEC) or anonymous RX mapping
        prot = raw.get("prot")
        has_exec = bool(raw.get("prot_exec")) or bool(raw.get("prot_rwx")) or (
            isinstance(prot, int) and not isinstance(prot, bool) and (prot & 0x4) != 0
        )
        if (hook == "mprotect" or ev_type in ("rwx_mprotect", "anon_rx_map")) and has_exec:
            rwx_hits.append({
                "hook": hook or ev_type,
                "size": int(raw.get("size") or 0),
                "prot_rwx": bool(raw.get("prot_rwx")),
            })

        # 2. Dynamic DexClassLoader / dlopen from writable staging path
        if hook in ("DexClassLoader", "dlopen", "android_dlopen_ext") or ev_type in ("dex_load", "so_load"):
            p_raw = str(raw.get("path") or "").strip()
            marker = _staging_marker(p_raw)
            if p_raw and marker is not None:
                dyn_loads.append({
                    "hook": hook or ev_type,
                    "basename": _safe_basename(p_raw),
                    "staging_area": marker,
                })

        # 3. Runtime SSL_write / connect to non-allowlisted host
        if hook in ("SSL_write", "connect") or ev_type in ("ssl_write", "net_connect"):
            host = _extract_host(raw)
            if host and not _is_allowlisted_host(host, allowlist) and host not in seen_c2:
                seen_c2.add(host)
                c2_hosts.append(host)

    findings: list[dict[str, Any]] = []
    if rwx_hits:
        findings.append({
            "rule": "runtime.frida.rwx_mprotect_or_unpack",
            "severity": "high",
            "message": f"Runtime PROT_EXEC/RWX memory protection observed ({len(rwx_hits)} event(s)).",
            "evidence": {
                "mitre": ["T1027.002"],
                "event_count": len(rwx_hits),
                "samples": rwx_hits[:5],
            },
        })

    if dyn_loads:
        findings.append({
            "rule": "runtime.frida.dynamic_dex_or_so_load",
            "severity": "high",
            "message": f"Dynamic DEX/SO load from writable staging directory ({len(dyn_loads)} event(s)).",
            "evidence": {
                "mitre": ["T1620"],
                "event_count": len(dyn_loads),
                "loaded_artifacts": dyn_loads[:5],
            },
        })

    if c2_hosts:
        findings.append({
            "rule": "runtime.frida.c2_plaintext_endpoint",
            "severity": "high",
            "message": f"Runtime outbound plaintext/SSL traffic to {len(c2_hosts)} non-allowlisted host(s).",
            "evidence": {
                "mitre": ["T1071"],
                "hosts": sorted(c2_hosts)[:10],
            },
        })

    return {
        "schema_version": SCHEMA_VERSION,
        "event_count": len(events),
        "findings": findings,
        "summary": {
            "rwx_events": len(rwx_hits),
            "dynamic_loads": len(dyn_loads),
            "c2_hosts": sorted(c2_hosts),
            "finding_count": len(findings),
        },
    }


def _boot_avd_and_wait(avd_name: str, *, boot_timeout_s: float = 45.0) -> dict[str, Any]:
    emu_bin = _discover_emulator_binary()
    if not emu_bin:
        return {"booted": False, "status": "emulator_not_found"}
    try:
        subprocess.Popen(
            [emu_bin, "-avd", avd_name, "-no-window", "-no-audio", "-no-boot-anim"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError as exc:
        return {"booted": False, "status": f"emulator_launch_error:{type(exc).__name__}"}

    deadline = time.monotonic() + max(5.0, float(boot_timeout_s))
    while time.monotonic() < deadline:
        info = list_adb_devices(timeout_s=3.0)
        if info["available"] and info["online_count"] > 0:
            return {"booted": True, "status": "ok", "adb_info": info}
        time.sleep(2.0)
    return {"booted": False, "status": "emulator_boot_timeout"}


def _ensure_apk_installed(adb_bin: str, apk_path: Path, package_name: str) -> bool:
    try:
        chk = subprocess.run(
            [adb_bin, "shell", "pm", "path", package_name],
            capture_output=True,
            text=True,
            timeout=10.0,
        )
        if chk.returncode == 0 and "package:" in chk.stdout:
            return True
        if not apk_path.is_file():
            return False
        inst = subprocess.run(
            [adb_bin, "install", "-r", "-g", str(apk_path)],
            capture_output=True,
            text=True,
            timeout=120.0,
        )
        return inst.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _try_start_frida_server(adb_bin: str) -> bool:
    try:
        subprocess.Popen(
            [adb_bin, "shell", "su", "-c", "/data/local/tmp/frida-server -D"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        time.sleep(1.0)
        return True
    except OSError:
        return False


def _capture_proc_maps(adb_bin: str, pid: int) -> list[dict[str, Any]]:
    try:
        proc = subprocess.run(
            [adb_bin, "shell", "su", "-c", f"cat /proc/{int(pid)}/maps"],
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if proc.returncode == 0 and proc.stdout:
            return parse_proc_maps_snapshot(proc.stdout)
    except (OSError, subprocess.SubprocessError):
        pass
    return []


def run_dynamic_frida_probe(
    apk_path: str | Path,
    *,
    package_name: str | None = None,
    duration_s: float = 10.0,
    auto_boot: bool = False,
    avd_name: str | None = None,
    boot_timeout_s: float = 45.0,
    auto_install: bool = True,
    auto_start_frida: bool = True,
    capture_proc_maps: bool = True,
) -> dict[str, Any]:
    """Run read-only Frida dynamic probe over ADB if both device and Frida are available."""
    artifact_name = _safe_basename(apk_path)
    adb_info = list_adb_devices()
    if (not adb_info["available"] or adb_info["online_count"] == 0) and auto_boot:
        emu_info = discover_emulators()
        target_avd = avd_name or (emu_info["avds"][0] if emu_info["avds"] else None)
        if target_avd and emu_info["avd_emulator_bin"]:
            boot_res = _boot_avd_and_wait(target_avd, boot_timeout_s=boot_timeout_s)
            if boot_res.get("booted") and isinstance(boot_res.get("adb_info"), dict):
                adb_info = boot_res["adb_info"]

    if not adb_info["available"] or adb_info["online_count"] == 0:
        return {
            "schema_version": SCHEMA_VERSION,
            "available": False,
            "status": "skipped_no_device",
            "artifact_name": artifact_name,
            "adb_status": adb_info["status"],
            "findings": [],
            "events_captured": 0,
        }

    frida_info = discover_frida()
    if not frida_info["available"] or not frida_info["python_module"]:
        return {
            "schema_version": SCHEMA_VERSION,
            "available": False,
            "status": "skipped_no_frida",
            "artifact_name": artifact_name,
            "online_devices": adb_info["online_count"],
            "findings": [],
            "events_captured": 0,
        }

    if not package_name or not str(package_name).strip():
        return {
            "schema_version": SCHEMA_VERSION,
            "available": True,
            "status": "skipped_missing_package",
            "artifact_name": artifact_name,
            "online_devices": adb_info["online_count"],
            "findings": [],
            "events_captured": 0,
        }

    adb_bin = discover_adb_binary()
    pkg = str(package_name).strip()
    if auto_install and adb_bin:
        _ensure_apk_installed(adb_bin, Path(apk_path), pkg)

    import frida  # type: ignore[import-not-found]

    captured: list[dict[str, Any]] = []
    session = None
    pid: int | None = None
    try:
        device = frida.get_usb_device(timeout=5)
        try:
            pid = device.spawn([pkg])
            session = device.attach(pid)
        except Exception:  # noqa: BLE001
            if auto_start_frida and adb_bin and _try_start_frida_server(adb_bin):
                pid = device.spawn([pkg])
                session = device.attach(pid)
            else:
                raise
        script = session.create_script(FRIDA_RUNTIME_PROBE_JS)

        def _on_message(message: dict[str, Any], _data: Any) -> None:
            if message.get("type") == "send" and isinstance(message.get("payload"), dict):
                captured.append(message["payload"])

        script.on("message", _on_message)
        script.load()
        device.resume(pid)
        time.sleep(max(0.5, min(float(duration_s), 60.0)))
        if capture_proc_maps and adb_bin and pid is not None:
            captured.extend(_capture_proc_maps(adb_bin, pid))
    except Exception as exc:  # noqa: BLE001
        return {
            "schema_version": SCHEMA_VERSION,
            "available": True,
            "status": f"probe_error:{type(exc).__name__}",
            "artifact_name": artifact_name,
            "findings": [],
            "events_captured": len(captured),
        }
    finally:
        if session is not None:
            try:
                session.detach()
            except Exception as exc:  # noqa: BLE001
                logging.getLogger(__name__).debug("frida session.detach() failed: %s", exc)

    parsed = parse_runtime_trace_events(captured)
    return {
        "schema_version": SCHEMA_VERSION,
        "available": True,
        "status": "ok",
        "artifact_name": artifact_name,
        "events_captured": len(captured),
        "findings": parsed["findings"],
        "summary": parsed["summary"],
    }


def _run_self_check() -> int:
    for hook_tok in ("dlopen", "android_dlopen_ext", "mprotect", "DexClassLoader", "SSL_write"):
        assert hook_tok in FRIDA_RUNTIME_PROBE_JS, f"missing hook {hook_tok}"

    malicious_events = [
        {"event": "rwx_mprotect", "hook": "mprotect", "size": 65536, "prot": 7, "prot_exec": True, "prot_rwx": True},
        {"event": "dex_load", "hook": "DexClassLoader", "path": "/data/local/tmp/stage2_payload.dex"},
        {"event": "so_load", "hook": "android_dlopen_ext", "path": "/data/user/0/com.example.app/files/libdrop.so"},
        {
            "event": "ssl_write",
            "hook": "SSL_write",
            "payload_preview": "POST /api/key HTTP/1.1\r\nHost: keyserver.evil-c2.example\r\n\r\n",
        },
        {"event": "ssl_write", "hook": "SSL_write", "host": "play.googleapis.com"},
    ]
    res = parse_runtime_trace_events(malicious_events)
    rules = {f["rule"] for f in res["findings"]}
    assert rules == {
        "runtime.frida.rwx_mprotect_or_unpack",
        "runtime.frida.dynamic_dex_or_so_load",
        "runtime.frida.c2_plaintext_endpoint",
    }, f"unexpected rules: {rules}"
    assert res["summary"]["c2_hosts"] == ["keyserver.evil-c2.example"]

    benign_events = [
        {"event": "so_load", "hook": "dlopen", "path": "/system/lib64/libc.so"},
        {"event": "ssl_write", "hook": "SSL_write", "host": "android.googleapis.com"},
    ]
    benign_res = parse_runtime_trace_events(benign_events)
    assert benign_res["findings"] == [], f"expected 0 benign findings, got {benign_res['findings']}"

    sample_maps = "\n".join([
        "7f10000000-7f10010000 rwxp 00000000 00:00 0                              [anon:jit-unpack]",
        "7f20000000-7f20020000 r-xp 00000000 fd:01 12345                          /data/app/com.example/lib/arm64/libtrampoline.so",
        "7f30000000-7f30004000 r--p 00000000 fd:01 12346                          /data/local/tmp/stage2.dex",
        "7f40000000-7f40080000 r-xp 00000000 fd:00 100                            /system/lib64/libc.so",
    ])
    maps_events = parse_proc_maps_snapshot(sample_maps)
    assert len(maps_events) == 3, f"expected 3 proc_maps events, got {len(maps_events)}"
    maps_parsed = parse_runtime_trace_events(maps_events)
    maps_rules = {f["rule"] for f in maps_parsed["findings"]}
    assert maps_rules == {
        "runtime.frida.rwx_mprotect_or_unpack",
        "runtime.frida.dynamic_dex_or_so_load",
    }, f"unexpected proc_maps rules: {maps_rules}"

    adb_state = list_adb_devices(timeout_s=2.0)
    assert adb_state["schema_version"] == SCHEMA_VERSION
    emu_state = discover_emulators()
    assert emu_state["schema_version"] == SCHEMA_VERSION
    assert isinstance(emu_state["avds"], list)
    assert isinstance(emu_state["avd_emulator_bin"], bool)
    assert isinstance(emu_state["ldplayer_available"], bool)
    emu_json = json.dumps(emu_state)
    assert ":\\" not in emu_json and ":/" not in emu_json, f"Host path leaked in discover_emulators: {emu_json}"

    print(
        json.dumps({
            "self_check": "PASS",
            "schema_version": SCHEMA_VERSION,
            "rules_fired": sorted(rules),
            "adb_available": adb_state["available"],
            "online_devices": adb_state["online_count"],
            "avds": emu_state["avds"],
            "avd_emulator_bin": emu_state["avd_emulator_bin"],
            "ldplayer_available": emu_state["ldplayer_available"],
        })
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Layer 9 ADB + Frida Dynamic Instrumentation Bridge.")
    parser.add_argument("target", nargs="?", default=None, help="APK path or JSON trace file to parse.")
    parser.add_argument("--package", default=None, help="Android package name for live Frida spawn.")
    parser.add_argument("--duration-s", type=float, default=10.0, help="Bounded live probe duration in seconds.")
    parser.add_argument("--boot-emulator", action="store_true", help="Auto-boot headless AVD if no ADB device online.")
    parser.add_argument("--avd", default=None, help="Optional AVD name to boot when --boot-emulator is set.")
    parser.add_argument("--self-check", action="store_true", help="Run built-in trace parser & ADB discovery self-check.")
    args = parser.parse_args(argv)

    if args.self_check:
        return _run_self_check()
    if not args.target:
        parser.error("provide <apk_or_trace.json> or --self-check")

    target_p = Path(args.target)
    if target_p.suffix.lower() == ".json":
        raw = json.loads(target_p.read_text(encoding="utf-8"))
        events = raw.get("events") if isinstance(raw, dict) else raw
        out = parse_runtime_trace_events(events if isinstance(events, list) else [])
    else:
        out = run_dynamic_frida_probe(
            target_p,
            package_name=args.package,
            duration_s=args.duration_s,
            auto_boot=bool(args.boot_emulator),
            avd_name=args.avd,
        )

    print(json.dumps(out, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
