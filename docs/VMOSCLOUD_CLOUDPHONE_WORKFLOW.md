# VMOSCloud ARM64 Cloud Phone Workflow

> Provider adapter: [`integrations/vmoscloud_cloudphone.py`](../integrations/vmoscloud_cloudphone.py).
> API client provenance: `ealmfr7/vmoscloud-api` (Python SDK, commit `cfb1e9a`) — the
> V2 signing scheme and endpoint catalog below were verified against the live API.

## 1. What this adds to tool-graph

tool-graph stays a static / cross-surface scanner. This integration only adds a
**live ARM64 Android endpoint** that can be driven from the shell for dynamic
confirmation when local static analysis is not enough (Unity/Flutter/obfuscated
apps, runtime-only API routes, server-side BOLA/IDOR). No core module, planner
cost, or MCP tool is changed by this workflow.

## 2. Credentials (never in the repository)

Put the account Access Key / Secret Key in `~/.vmoscloud/config.json` (outside
the repo) or export them:

```
VMOSCLOUD_ACCESS_KEY=<Access Key ID>
VMOSCLOUD_SECRET_KEY=<Secret Access Key>
VMOSCLOUD_BASE_URL=https://api.vmoscloud.com   # optional
```

`config.json` shape:

```json
{"access_key": "<Access Key ID>", "secret_key": "<Secret Access Key>", "base_url": "https://api.vmoscloud.com"}
```

The adapter resolves environment variables first, then `config.json`. It never
prints or logs the secret or the SSH password. `adb-info` saves the full ADB
record (with SSH key) to `~/.vmoscloud/<padCode>.adb.json` and prints only the
sanitized view. Do not commit `~/.vmoscloud/` or paste keys into reports.

## 3. API signing (V2)

Every call is `POST <base><path>` with compact JSON (`separators=(",",":")`,
`ensure_ascii=False`):

| Header | Value |
|---|---|
| `X-Access-Key` | Access Key ID |
| `X-Timestamp` | Unix seconds as string |
| `X-Sign` | `sha256(secret_key + timestamp + path + json_body)` hex |
| `Content-Type` | `application/json` |

Response envelope: `{"code":200,"msg":"success","data":...}`; any other `code`
is an error. Verified live: `POST /vcpcloud/api/padApi/userPadList` with
`{"page":1,"pageSize":100}` returned one ARM64 device (`padCode=APP64P6U8VNV2KN4`,
Android 13, V06 config).

Named endpoints wired in the adapter (catalog from `ealmfr7/vmoscloud-api`):

| Name | Path | Use |
|---|---|---|
| `devices` | `/vcpcloud/api/padApi/userPadList` | list account cloud phones |
| `device_info` | `/vcpcloud/api/padApi/padInfo` | one phone (`padCode`) |
| `get_adb` | `/vcpcloud/api/padApi/adb` | request ADB/SSH connection info (`padCode`, `enable`, `expireMinutes`) |
| `enable_adb` | `/vcpcloud/api/padApi/openOnlineAdb` | toggle online ADB (`padCodes`, `openStatus`) |
| `screenshot` | `/vcpcloud/api/padApi/screenshot` | take screenshot (`padCode`) |
| `installed_apps` | `/vcpcloud/api/padApi/listInstalledApp` | installed apps |
| `adb_cmd_async` | `/vcpcloud/api/padApi/asyncCmd` | async ADB command |
| `restart` | `/vcpcloud/api/padApi/restart` | destructive; requires `confirm=True` |

Additional catalog (from the SDK, not wrapped in the adapter): `get_device_groups`,
`get_device_properties`, `set_gps`, `set_timezone`, `set_language`, `tap`, `swipe`,
`input_text`, `run_adb_async`, `reset_devices`, `replace_device`, `install_app`,
`start_app`, `stop_app`, `restart_app`, `upload_file`, `get_sdk_token`, Flow
automation scripts/tasks, automation accounts. See
`tools/github/vmoscloud-api/src/vmoscloud_api/endpoints/*.json` in the
`api-re-glue` workspace for the complete list.

## 4. ADB over the VMOS SSH gateway (verified)

`get_adb` returns:

- `command`: `ssh ... s@<gateway> -p <port> -L <local_port>:localhost:1 -Nf`
- `key`: SSH password (one-time / expire-bound)
- `adb`: `adb connect localhost:<local_port>`
- `expireTime`: expiry timestamp

Steps performed and verified on this host:

```powershell
# 1) List devices (signed API call)
python integrations/vmoscloud_cloudphone.py devices

# 2) Request ADB info (saves full info to ~/.vmoscloud/<pad>.adb.json, prints sanitized)
python integrations/vmoscloud_cloudphone.py adb-info --pad APP64P6U8VNV2KN4

# 3) Start loopback tunnel in background (paramiko; no PuTTY/plink required)
Start-Process python -ArgumentList "integrations/vmoscloud_cloudphone.py tunnel --pad APP64P6U8VNV2KN4" -WindowStyle Hidden

# 4) Connect host adb through the tunnel and inspect
adb connect localhost:<local_port>
adb devices -l
adb -s localhost:<local_port> shell getprop ro.product.cpu.abi    # arm64-v8a
adb -s localhost:<local_port> shell getprop ro.build.version.release  # 13
adb -s localhost:<local_port> shell 'id; getprop ro.boot.pad_code'    # uid=0(root), padCode
```

Observed device facts: `arm64-v8a`, Android 13 (SDK 33), model `2201117PG`,
`ro.boot.pad_code=APP64P6U8VNV2KN4`, shell uid=0 with full `CapEff=000001ffffffffff`,
Seccomp=0, kernel `Linux 6.1.158-g0c90679a3d25-dirty aarch64`. The account's device
is ARM64 — this is the ARM64 endpoint the local AVD (x86_64, no KVM) never had.

For a manual tunnel instead of the adapter, `~/.vmoscloud/tunnel.py` on this host
uses paramiko with the password from `get_adb`; any SSH client supporting
password auth + `-L` works (OpenSSH `sshpass`, PuTTY `plink -pw`).

## 5. What was tested on the VMOS ARM64 phone (honest status)

| Step | Result |
|---|---|
| `adb connect` + shell as root | PASS (`uid=0`, full caps) |
| Push `stackplz` v3.0.3 ARM64 + its `user/config/*.json` | PASS (binary runs, `--help` OK; note: run from `/data/local/tmp`, `-o` path is relative to cwd) |
| `stackplz -p <pid> --syscall openat` | **FAIL**: `map ... operation not permitted (MEMLOCK may be too low...)` |
| `stackplz -p <pid> --brk 0x...:x` (hw breakpoint) | **FAIL** at map create: `operation not permitted` |
| `ecapture` v2.12.2 Android ARM64 | binary runs; `probe start failed: [400] failed to load eBPF program 'openssl manager init': map tls_events: map create: operation not permitted` |
| `frida-server` 17.31.0 ARM64 | **PASS**: deployed, started on phone, remote device enumerated 95 processes over `adb forward tcp:27042 tcp:27042`; Frida hooks are usable for dynamic instrumentation on this phone |

Root cause of the eBPF failure: the VMOS kernel (`6.1.158`, Android 13 guest)
denies `bpf()` map creation from the shell/root domain even though
`unprivileged_bpf_disabled=0` and the process holds full capabilities. `stackplz`
and `ecapture` both use libbpf/eBPF maps, so neither can load on this provider's
kernel as shipped. This is a provider/kernel restriction, not a missing config
(raising `ulimit -l unlimited` did not help; SELinux is enforcing on the guest).

Consequences:

- **eBPF kernel capture (`ecapture`, `stackplz`) does NOT work on VMOSCloud.**
  Do not use VMOSCloud for eBPF-based TLS/plaintext capture. Use a KVM-capable
  ARM64 host (Cuttlefish / QEMU + Redroid) or a physical ARM64 device for those.
- **What works on VMOSCloud**: ARM64 native execution of the target app, root
  shell, ADB push/pull/install, Frida instrumentation (hook `libssl.so`, BoringSSL
  `SSL_read`/`SSL_write`, JNI signer methods, dump decrypted request/response),
  screenshots/taps via API, running the ARM64 target `.so` with `frida` or an
  injected agent, and using `api-re-glue` replay/fuzz/signer against captured
  requests.
- The `ecapture-v2.12.2-android-arm64.tar.gz` binary is kept at
  `api-re-glue/tools/ecapture-android/ecapture-v2.12.2-android-arm64/` for use on
  a KVM-capable ARM64 target; it will keep failing on VMOSCloud unless the
  provider changes kernel settings.
- `stackplz` config: the device needs `user/config/*.json` in the current working
  directory; run `cd /data/local/tmp && ./stackplz ...`.

## 6. End-to-end dynamic workflow (verified pieces)

1. **Static triage first** — run tool-graph (`cross-surface` / `auto-deep`) on the
   APK / `.so` / JS / captures to inventory endpoints, secrets digests, native
   signer candidates. This stays the primary tool-graph path.
2. **ARM64 live endpoint** — VMOSCloud `devices` -> `adb-info` -> `tunnel` ->
   `adb connect`; install the target APK (`adb -s localhost:<port> install ...`).
3. **Signature from the real `.so`** — on an ARM64 device (VMOSCloud via Frida, or
   KVM ARM64 for runidbg/unidbg), call the native signer:
   - local emulation: `api-re-glue` `runidbg-cli serve signer/runidbg_signer.js`
     exposes `POST /call/sign`; `glue diff` / `glue replay` re-sign request bodies.
   - on-device: Frida hooks the JNI native sign method and calls it with the
     current request body; feed the resulting signature into the replayed request.
4. **Capture traffic** — on a KVM-capable target use ecapture (`tls --model pcapng`);
   on VMOSCloud where eBPF is blocked use a Frida BoringSSL hook to log plaintext
   HTTP/1.1 or HTTP/2 frames (or run an on-device MITM proxy under your control).
   `glue capture` converts ecapture pcapng into canonical transactions; Frida
   output can be shaped into the same replay config.
5. **Differential verification** — `glue diff` (BOLA/IDOR/Race, state read-back
   `verify`, login/session, rate-limit/backoff, signer RPC) or GitHub-reused
   `idoraider` (dual-token BOLA/IDOR templates). For BOLA/IDOR proof, require
   owner read-back state change (see `api-re-glue/README.md`).
6. **Save evidence** — reports stay in the workspace outside this repo's tracked
   files; never commit live tokens, AK/SK, or SSH password from `get_adb`.

## 7. Operational rules (permanent)

- Never commit credentials. VMOSCloud AK/SK lives only in `~/.vmoscloud/config.json`
  (mode 0600 on POSIX; on Windows restrict with `icacls` to the current user) or env.
- `get_adb` `key` is a password printed only to the local 0600 state file; redact
  it in any transcript/log you keep.
- Destructive endpoints (`restart`, `reset_devices`, `replace_device`, account
  delete) require explicit `confirm=True` in the adapter; never call them to "fix"
  a capture failure.
- The account's VMOSCloud plan is `authorizeStatus=unauthorized` (trial); devices
  can expire — check `suggestedRenewalTime` / `signExpirationTime` before long runs.
- Record which provider/kernel was used for every capture: eBPF works only where
  `bpf()` map creation is allowed; VMOSCloud is **not** such a host.
