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
