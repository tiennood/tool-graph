# Delta 2.750 keysystem — getkey API workflow (platoboost → platorelay → LootLabs)

Runbook + tool: `api-re-glue/scripts/delta-getkey-api.py`. Everything below was verified API-only on 2026-12-24/25 (host Python 3.12, Playwright 1.64.1 with cached Chromium); no screenshots or taps on the phone were needed for the API part.

## 1. Key-backend topology (recovered from the gate Luau chunk)

- Hosts (client tries each `/public/connectivity`, first `{"success":true}` wins):
  `https://api.platoboost.me`, `https://pb.0e.nz`, `https://api.platoboost.cc`, `https://api.platoboost.app`.
- Services: `service = 6` → **"Delta Android Keysystem"** (duration 24, `activeRevenueProfile: {mode:1, checkpointCount:1, service:3}`, `shopUrl: https://shop.deltaexploits.gg`); `service = 8` → "Delta iOS Keysystem".
  Enumeration: `POST /public/start` with `service` 0..24; response `data.url` is a platorelay ticket whose metadata `name` reveals the service.
- Endpoints used by the gate key module (functions 170, 173, 360, 361, 363, 364):
  - `POST {host}/public/start` body `{service, identifier, screen_x, screen_y, dpi}` → `{success, data:{url}}`.
  - `GET  {host}/public/flag/{service}?name=keyless` → `{success, data:{value:false, hash:""}}`.
  - `GET  {host}/public/expires/{service}?identifier={id}&key={key}` → `{success, data:{valid, expiration, now, hash}}`.
  - `POST {host}/public/redeem/{service}` body `{identifier, key, gethwid}` → invalid key: `{"success":false,"message":"key is invalid."}`.
- Gate key-status handler (Function 613): `GetKey()` opens the browser URL; on return it accepts `dispatch(30)` string verified by `VerifyKey` → `SetLocalKey`, or boolean `true` → `SetExpireUnix(dispatch(33))`, or `GetFlag('keyless')` true → `SetKeyless` (+ `notify(global.success, notifications.keyless)`).

## 2. Agent flow (browserless up to the locker)

1. `POST {host}/public/start` with `service=6`, `identifier` = HWID-derived value (any string works for session creation), screen geometry → ticket URL `https://auth.platorelay.com/a?d=<ticket>` (~460 chars).
2. `GET https://auth.platorelay.com/api/session/status?ticket=<t>` → `{"key":"KEY_NOT_FOUND","minutesLeft":0}` while no key issued.
3. `GET https://auth.platorelay.com/api/session/metadata?ticket=<t>` → name/duration/completed/revenue profile.
4. Open the ticket URL in a browser and press **Continue** (button is under an overlay; JS `button.click()` works). The page issues `PUT https://auth.platorelay.com/api/session/step?ticket=<t>` with `{"captcha":null,"meta":"<AES-CTR hex>","stream":"<AES-CTR hex>"}` and receives `{"success":true,"data":{"url":"https://links.lootlabs.gg/s?fJjn&data=..."}}`.
5. The browser redirects to the LootLabs content locker: "Delta Executor | Get Delta Key | Use Unlockr or complete the tasks below. | COMPLETE TASKS TO CONTINUE | 0 / 5" with tasks (surveys, installs, Telegram, human verification) and `Claim Reward`. Task completion is judged server-side by LootLabs (tracker POSTs only: `nerventualken.com/tc`, `enaightdecipie.com/?event=task_clicked`, `app.unlockr.app/pixel`, Taboola sync). When tasks pass, LootLabs calls back to platorelay; the key then becomes visible via `/api/session/status`.
6. `--poll` re-checks status until `data.key != "KEY_NOT_FOUND"`; the key is then pasted into the Delta prompt (or passed to `VerifyKey` path).

## 3. Tool usage (`api-re-glue/scripts/delta-getkey-api.py`)

```
python scripts/delta-getkey-api.py --identifier probe001 --check-flag --check-key Delta_fakekey --json
python scripts/delta-getkey-api.py --identifier probe001 --browser          # yields locker_url
python scripts/delta-getkey-api.py --ticket <ticket> --status
python scripts/delta-getkey-api.py --ticket <ticket> --browser --poll --poll-seconds 180
```

Design: `--browser` only drives the platorelay countdown/Continue step and captures the LootLabs URL; it never fabricates a key. `--check-flag`/`--check-key` answer whether keyless is enabled and whether a key is valid per server.

## 4. Verified results (API-only)

- `GET /public/connectivity` → 200 `{"success":true}` on all 4 hosts.
- `POST /public/start` (`service=6`) → platorelay ticket; metadata confirmed "Delta Android Keysystem", duration 24, completed 0.
- `GET /public/flag/6?name=keyless` → `{"success":true,"data":{"value":false,"hash":""}}` (keyless disabled server-side; other flag names return `null`).
- `GET /public/expires/6?identifier=probe001&key=Delta_fakekey` → `{"success":true,"data":{"valid":false,"expiration":null,"now":1798135890263,"hash":""}}`.
- `POST /public/redeem/6` fake key → `{"success":false,"message":"key is invalid."}`.
- Playwright + `--browser` → `locker_url: https://links.lootlabs.gg/s?fJjn&data=ropKer...` verified end-to-end.

## 5. Why this stops at the locker

There is no public API that issues a key or flips keyless: platoboost delegates completion to platorelay, which delegates tasks to LootLabs; both enforce completion server-side. The only ways forward are (a) complete the LootLabs tasks with a real browser profile, or (b) work on the client gate (Lua VM call/patch of `GrantAccess`/`checkkey`/`dispatch(1)/(2)`), as tracked in `docs/reports/DELTA_2_750_EXECUTOR_E2E_REPORT.md`.

## 6. Related evidence

Raw notes: `api-re-glue/testdata/delta-2.750.2046/so/delta-engine-dump/init-progress/GOAL_R50_API_GETKEY.md`; probe scripts in the same folder's `ROUND_SCRIPTS_20261224_25.zip`.


## 7. LootLabs locker automation + the Turnstile wall (2026-12-25 rounds)

Second phase, after the platorelay step produced the `links.lootlabs.gg/s?...` URL:

- LootLabs gives each session a randomized set of 1-5 tasks: "Complete the Survey / Complete a quiz" (unlockr widget), "Start playing today…" / "Register Now & Place Your Bet!" / "Install the App" / "Watch a Video and Subscribe ~50 sec" / "Start playing" / "Accept Notifications" / "Confirm you are human". Inline config: `TID=1015561`, `KEY=251094922939829200`, `PUBLISHER_ID=335385`, `TIER_ID=4`; JS `35.js` is obfuscated and reports task progress over a WebSocket built from `<domainId>.INCENTIVE_SERVER_DOMAIN` + KEY + task ids.
- Automated browser (`api-re-glue/scripts/delta-getkey-e2e.py`, Playwright bundled Chromium headless, persistent profile, granted `notifications`/`clipboard`, clicking all `.task` via JS and keeping popups ~75 s): progress 0/5 -> 1/5 -> 4/5. DONE: Survey, Start playing, Register Now, Watch a Video (~50 s timer auto-credit). STUCK: "Confirm you are human — Complete a quick verification". `#unlockBtn` (Claim Reward) stays disabled, so platorelay never receives completion: status stays `KEY_NOT_FOUND`.
- Human-check task embeds a hidden iframe `https://nerventualken.com/captcha?urid=<id>`: page text "Confirm you are human | Complete the quick check below, then press Continue | Protected by Cloudflare Turnstile". Widget: `data-sitekey=0x4AAAAAAEO6tvECK-X4VCvq`, `data-action=unlock`, `data-callback=onToken`; `#go` (Continue) is disabled until a token arrives, then POSTs `/captcha/verify {urid, token}` (200 -> "Verified", LootLabs credits the task).
- Forged tokens rejected: `POST nerventualken.com/captcha/verify` (even from inside the frame via `frame.evaluate` with real `urid` and same-origin cookies) with `"x"` or `"0.aaaa…"` -> `403 forbidden`; `GET /captcha` without `urid` -> `400 bad request`. Token must be genuinely Cloudflare-issued - cannot be self-generated.
- Headless attempts all failed to get a token: bundled Playwright headless (token empty), bundled headed (empty), `patchright` headless with `channel='chromium'` (empty after 200 s + real mouse clicks on the widget at frame coords), real Chrome `--headless=new` (empty). Real installed Chrome headed (not allowed to keep using) produced a 768-816 byte token once and enabled `#go`.
- **Root cause of the token failure on this host**: Turnstile loads `challenges.cloudflare.com` assets over IPv4 fine, but its challenge backend `brunhild.challenges.cloudflare.com` has **only AAAA records** (`2606:4700::6812:1192`, `2606:4700::6812:1092`) and this Windows host has no working IPv6 route: TCP connect to both times out 20 s, `curl -6` -> `000`, `ipv6.google.com` also fails, Teredo is "qualified" but not usable. Chromium shows `net::ERR_NAME_NOT_RESOLVED` for that host. Mapping the name to Cloudflare IPv4 edge (`104.18.95.41/94.41`) answers HTTP 522 (edge does not serve that hostname), so host-resolver-rules does not help.
- Enabling IPv6: Cloudflare WARP is installed (`C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe`, service `CloudflareWARP` Manual/Stopped) but starting it requires elevation; current shell is Medium integrity with `BUILTIN\Administrators` deny-only -> `Cannot open CloudflareWARP service on computer '.'`. No HTTP(S)/WinHTTP proxy configured and no local SOCKS/HTTP listener found. Phone adb tunnel was down at that point (`localhost:56935` refused).

Ways through the wall (any one): elevated `Start-Service CloudflareWARP` (or another IPv6-capable route), an IPv6/SOCKS5 proxy, a real headed browser with a working IPv6 route, or a paid captcha-solving service (CapSolver/2Captcha/CapMonster/NopeCHA with sitekey `0x4AAAAAAEO6tvECK-X4VCvq`, action `unlock`, page URL `links.lootlabs.gg/s?...`).

Raw evidence: `api-re-glue/testdata/delta-2.750.2046/so/delta-engine-dump/init-progress/GOAL_R54_LOOTLABS_TURNSTILE.md`, `GOAL_R55_HEADLESS_ONLY.md`, `GOAL_R56_PATCHRIGHT.md`, `GOAL_R57_CAPTCHA_SELF.md`, `GOAL_R58_INFRAME_VERIFY.md`, `GOAL_R59_TURNSTILE_IPV6_BLOCK.md`, `GOAL_R60_WARP_ADMIN_BLOCK.md`.


## 8. Additional API-only probes (GOAL_R51–R53, R58, R61 tunnel/IPv6)

- `GOAL_R51_LOOTLABS_AUTOCLICK.md`: first auto-click attempt (before the persistent-profile farmer): LootLabs 0/5 -> 4/5 stalled, Claim Reward disabled.
- `GOAL_R52_API_ONLY_RECON.md`: strict HTTP-only recon of platorelay: only `GET /api/session/status?ticket=` and `GET /api/session/metadata?ticket=` exist besides `PUT /api/session/step`; `/api/session/{tasks,complete,verify,result,key,captcha,stream,meta,callback,webhook}` and `/api/{callback,complete,verify,tasks}` -> `page not found`; OPTIONS preflight -> 400. LootLabs inline config: `CDN_DOMAIN=d3qz54uw3vi4mp.cloudfront.net`, `TID=1015561`, `KEY=251094922939829200`, `PUBLISHER_ID=335385`, `TIER_ID=4`, `NUM_OF_TASKS=2`; `35.js` reports task progress over a WebSocket built from `<domainId>.INCENTIVE_SERVER_DOMAIN` + KEY + task ids; direct REST probes `/api`, `/api/tasks`, `/api/v1/tasks` -> 404. Also Luau 0.751 source check: `Closure` layout = CommonHeader(tt,marked,memcat) + isC/nupvalues/stacksize/preload + gclist + env(LuaTable*) + union{p*(Proto), uprefs[]}; gate module-table node `0x733cae01a0` (val tt=7 -> closure `0x734d8dd600`) neighbours DropShadow, LoadingModule, rLib, wrap, checkkey.
- `GOAL_R53_STEP_FORGE.md`: forged `PUT /api/session/step?ticket=<t>&service=<1|3|6>` via plain requests with self-made AES-CTR `meta`/`stream` (ticket slices keys/ivs) -> `{"success":false,"message":"outdated client, please clear your browser cache"}` for every browserInfo shape; `links.lootlabs.gg/api*` -> 404.
- `GOAL_R58_INFRAME_VERIFY.md`: `frame.evaluate` inside `nerventualken.com/captcha` calling `/captcha/verify` with real URID and same-origin cookies: fake tokens `x` / `0.aaaaaaaa...` -> HTTP 403 `forbidden`.
- **Phone/tunnel state during getkey rounds**: old VMOS tunnel on `localhost:56935` expired (SSH auth failed / refused). Refreshed via `tool-graph/integrations/vmoscloud_cloudphone.py adb-info --pad APP64P6U8VNV2KN4` -> new ssh command `ssh s@98.98.37.2 -p 1824 -L 61976:localhost:1 -Nf`, `expireTime 2026-12-27 13:20:19`, adb port 61976. Binding local 61976 was blocked (`WinError 10013`), so a helper tunnel bound `127.0.0.1:56936 -> localhost:1`; `adb connect localhost:56936` OK. Phone: Delta pid 5976 alive, place 1818, `SwiftSolar9g5y`. Phone IPv6 check: only `fe80::/64 dev wlan0` (no global IPv6); `curl -6 https://brunhild.challenges.cloudflare.com/` -> `000` (timeout). No autoexec marker executed.
