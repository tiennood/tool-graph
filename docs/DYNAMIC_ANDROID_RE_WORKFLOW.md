# Dynamic Android RE + API verification workflow (VMOSCloud ARM64 / Delta findings)

This runbook captures the end-to-end procedure validated in this workspace
and where it stops. It complements `docs/RE_AGENT_WORKFLOW_STANDARD.md`.

## A. Cloud phone bring-up (VMOSCloud)

1. Store AK/SK only in `~/.vmoscloud/config.json` (or env
   `VMOSCLOUD_ACCESS_KEY`/`VMOSCLOUD_SECRET_KEY`).
2. `python integrations/vmoscloud_cloudphone.py devices` — list account
   phones. Live verified: `padCode=APP64P6U8VNV2KN4`, Android 13, arm64-v8a.
3. `adb-info --pad <PAD>` — saves full ADB/SSH record to
   `~/.vmoscloud/<pad>.adb.json`, prints sanitized view (no password).
4. `tunnel --pad <PAD>` (paramiko loopback forward) then
   `python integrations/vmoscloud_cloudphone.py adb --pad <PAD> -- shell id`.
   Verified: uid=0, kernel 6.1.158 aarch64, Android 13.

## B. On-phone instrumentation

- eBPF (`ecapture`, `stackplz`) fails on VMOS kernel: `bpf()` map create EPERM
  even as root with all caps, `unprivileged_bpf_disabled=0`, seccomp=0.
  Do not waste time on eBPF there; use Frida or ARM64 host/KVM.
- Frida: host venv with `frida==16.7.19` (`api-re-glue/tools/frida16/venv`),
  push `frida-server-16.7.19-android-arm64` to `/data/local/tmp`, run on
  `0.0.0.0:27043`, `adb forward tcp:27043 tcp:27043`. Frida 17.31 Java bridge
  hangs on Roblox/ART; 16.7.19 works.
- Plaintext HTTPS: hook exported `libssl.so` `SSL_read`/`SSL_write`; capture
  raw blocks. HTTP/2 HPACK+gzip decode with Python `hpack`/`hyperframe`.
  Verified real requests: AppsFlyer settings/events (H1.1), Roblox locale /
  clientsettingscdn / ephemeralcounters (H2).
- Memory dump: `Process.getModuleByName('libzstd-jni-1.5.7-6.so')`,
  `enumerateRanges('r--'/'r-x'/'rw-')`, `readByteArray` → `.bin` + sha256.

## C. Packed libzstd-jni (Delta engine) analysis

- Decoy: 148 zstd JNI exports + `JNI_OnLoad`; real engine is Rust
  (`luau-lifter/src/...`, Dear ImGui 1.92.9, DobbyHook, OpenSSL/curl).
- Disk `.data@0x614000` entropy 8.000; runtime `rx` dump 11,771,904 B entropy
  6.975, hash stable across 2 dumps (`5f0aa8d9...`).
- `init_array` 750 constructors (relocated pointers in runtime dump) all in
  unpacked region; `.ady` custom AX section 172,032 B.
- Reconstructed ELF overwritten with runtime bytes: dlopen ok only after
  zeroing INIT/FINI sizes (`inert2`); raw reconstructed crashes because
  constructor re-runs unpack pass on already-unpacked code (RAM word at fault
  PC differs from file). Inert loads; copy runtime rw snapshot into
  `base+0x1205000` works.
- JNI_OnLoad at `base+0x11759fc` is **not standard** (calls table slot
  `[[arg0]+0x738]`): FalsoJNI `&jni` executes it to `ret 0xffffffc0` but
  constructor0 `base+0x114e058` then sees invalid DirectBuffer handle `0xf`
  and self-destructs; real ART JNIEnv/JavaVM via minimal Android APK gives
  SIGSEGV (env) / SIGABRT in `ReleasePrimitiveArrayCritical` (vm). Custom ABI
  must be reversed before standalone engine init.
- Executor coupling: Delta needs Roblox process JNIEnv/GL/Luau hook points;
  extracted code is not a standalone executor.

## D. API verification (api-re-glue)

- Cookie login: normalize `.ROBLOSECURITY` to payload after `|_`; never call
  `/v2/logout` for CSRF probing (invalidates session).
- BOLA/IDOR: `glue diff` with 5 real accounts × 5 owner cases. Verified
  protected endpoints: economy currency/transactions (owner 200 / others
  403, 100 obs → 0 verdicts). Public endpoints (`/v1/users/{id}` etc.) are
  public-by-design; `/v1/users/authenticated` yields caller own identity
  (false-positive calibration).
- Signer RPC: `tools/runidbg-win/.../runidbg-cli.exe serve
  api-re-glue/signer/runidbg_signer.js -- listen ...`; dynamic signing of
  request bodies verified against HMAC expected value.
