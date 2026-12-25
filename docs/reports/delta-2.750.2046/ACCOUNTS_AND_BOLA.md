# Delta 2.750 — 5 Roblox accounts stored + real BOLA/IDOR matrix

## Accounts (cookies stored OUTSIDE repo only)

`~/.vmoscloud/roblox/accounts/<username>.json` — each has `cookie` (normalized payload after `|_`, used as `.ROBLOSECURITY=<cookie>`), `cookie_raw` (full with warning prefix), `id`, `name`, `auth_status`, `robux`, `friends`.
Index: `~/.vmoscloud/roblox/accounts-index.json`.

| Account | userId | auth check | robux | friends |
|---|---:|---|---:|---:|
| HunterJelly201785 | 12280479978 | 200 | 0 | 0 |
| Plasma_Titanzhj | 12280442474 | 200 | 0 | 0 |
| MightyCyber201387 | 12280452901 | 200 | 0 | 0 |
| JamesCircuit33455 | 12280449889 | 200 | 0 | 0 |
| IrisBlade71359 | 12280464660 | 200 | 0 | 0 |

Validated via `GET https://users.roblox.com/v1/users/authenticated` → 200 own identity. Earlier `SwiftSolar9g5y` (id 12244916561) cookie was invalidated by a logout probe; these 5 are fresh and valid. **Never call `/v2/logout` on them** (invalidates session).

## Real multi-account differential #1 — secured endpoint (NO BOLA)

`glue diff` config `~/.vmoscloud/roblox/glue-economy-bola-config.json`:
- base `https://economy.roblox.com`, 5 accounts × 5 cases (`owner` = each account, `params.id` = owner userId), request `GET /v2/users/{{id}}/transactions?limit=10&transactionType=Purchase`.
- Result: **25 observations** → owner 200 `{"data":[]}` (5×), non-owner all **403 `{"errors":[{"code":3,"message":"Insufficient permissions."}]}`** (20×) → **0 verdicts** (`glue-economy-bola-report.json`). Endpoint is access-controlled correctly; no IDOR.

## Real multi-account differential #2 — false-positive calibration

`glue diff` config `~/.vmoscloud/roblox/glue-5accounts-config.json`: same 5 accounts, request `GET https://users.roblox.com/v1/users/authenticated` with case owned by Hunter.
- Result: 5 observations, each 200 with the **caller's own** identity; engine emitted 4 `bola.cross_account_read (confirmed)` because non-owner got 2xx with different body. This is a **false positive**: endpoint has no object id, it always returns caller's own identity. Saved as calibration case: BOLA needs `params.id` pointing to victim object and response reflecting that object; otherwise use `request_key`/separate config and ignore own-identity endpoints.

## True across-all-5 matrix on protected transactions endpoint

For every case `tx-<owner>`: owner id → 200; every other of the 4 accounts → 403. Across 5 cases: 25 observations = 5×200 owner + 20×403 non-owner. No cross-account read on Roblox economy endpoint.

## Notes / next BOLA candidates

- Tried `/v1/users/{uid}/assets/collectibles` → 200 public (browse) for any account (public profile data, not BOLA by default). `/v1/messages` returns each caller's own inbox (no target id param). `/v1/email` returns own; accounts settings 404. These don't expose another account's private data.
- For any further IDOR test, only use accounts you own and read-only GETs; avoid state-changing endpoints on real Roblox. 
- Do not commit cookies or reports containing tokens; this directory is gitignored.
## Real multi-account differential #3 — currency endpoint (private per-user, NO BOLA)
- Config `~/.vmoscloud/roblox/glue-currency-bola-config.json`: base `https://economy.roblox.com`, 5 accounts × 5 owner cases, request `GET /v1/users/{{id}}/currency`.
- Result `glue-currency-bola-report.json`: **25 observations** = 5 owner×200 `{"robux":0}` + 20 non-owner×403 `{"errors":[{"code":1,"message":"The user is invalid."}]}` → **0 verdicts**. Properly access-controlled; no IDOR.
- Note: this endpoint intentionally returns generic 403/invalid-user for non-owner; currency is not public.


## Exhaustive read-only sweep (63 probes, 5 accounts) — ola-sweep-probe.json`n- Probed 63 user-scoped read-only GETs across economy/inventory/trades/friends/privatemessages/accountsettings/users/avatar/groups/game/apis with owner (HunterJelly201785) vs attacker (Plasma_Titanzhj).
- **Owner 200 & attacker 403 (protected, correct):** economy /v1/users/{id}/currency, /v2/users/{id}/transactions (Purchase/Sale/AffiliateSale) — 5 endpoints.
- **Both 200 (public-by-design or caller-own):** public profile /v1/users/{id}, avatar, currently-wearing, outfits, friends/followers/followings, collectibles, username-history, group roles, games — public Roblox data; privatemessages /v1/messages* and ccountsettings /v1/email return each caller own data (no object id param, not IDOR); /v1/users/authenticated, /v1/description, /v1/birthdate, /v1/gender return caller own data.
- **404/400:** trades /v1/users/{id}/trades/*, trade-settings, email/phone/two-step, validate-password, groups primary, inventory v1/v2 invalid asset type, etc.
- **No endpoint where attacker got 2xx but owner did not; no cross-account private object found in this read-only sweep.**
- Raw output: ola-sweep-probe.txt (63 entries owner+attacker status/body), script ola_sweep.py.\\n

## Exhaustive glue matrix (clean, rate-limited) — glue-economy-exhaustive-report.json`n- Config ~/.vmoscloud/roblox/glue-economy-exhaustive-config.json: 5 accounts × 5 owner cases × 4 requests (currency + transactions Purchase/Sale/AffiliateSale) = **100 observations**, base economy.roblox.com, rate 1 RPS.
- Result: **owner 200 = 20/20; non-owner 403 = 80/80; 0 verdicts**. Clean separation: every owner reads own currency/transactions (200), every other account gets 403 Insufficient permissions. No BOLA/IDOR on these economy endpoints.
- First run at 4 RPS had 6×429 (rate-limit) noise; retry honoring Retry-After at 1 RPS eliminated it.

