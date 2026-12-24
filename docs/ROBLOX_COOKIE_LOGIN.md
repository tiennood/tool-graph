# Roblox cookie login runbook (no secrets in repo)

## Cookie format

- `.ROBLOSECURITY` value as exported often includes `|WARNING:...|_` prefix. Roblox accepts the **payload after `|_`** as cookie value (verified 200 on `users.roblox.com/v1/users/authenticated`). Full prefixed value returned 401 in tests.
- Store the normalized payload outside the repo at `~/.vmoscloud/roblox/session.json`:
  `{"cookie":"<normalized payload>","id":<userId>,"name":"<username>"}` (env `RBX_COOKIE` also supported by `api-re-glue/scripts/roblox_cookie_login.py`).

## Login / auth check (verified when cookie valid)

```python
import requests
s = requests.Session()
s.headers.update({"Cookie": ".ROBLOSECURITY=" + COOKIE, "User-Agent": "Mozilla/5.0 ... Chrome/138.0.0.0 Safari/537.36",
                  "Accept": "application/json", "Origin": "https://www.roblox.com", "Referer": "https://www.roblox.com/"})
r = s.get("https://users.roblox.com/v1/users/authenticated", timeout=20)   # 200 {"id":...,"name":...}
uid = r.json()["id"]
robux = s.get(f"https://economy.roblox.com/v1/users/{uid}/currency").json()   # {"robux":...}
```

Or `python scripts/roblox_cookie_login.py --check` (in `api-re-glue`, reads the session file / env, prints no cookie).

## CSRF-authenticated POST

Roblox rejects authenticated POST without CSRF token (`403 {"code":0,"message":"Token Validation Failed"}`) and returns `x-csrf-token` header. Set `X-CSRF-Token` on the session and retry the POST.

**Do NOT call `POST https://auth.roblox.com/v2/logout` just to test CSRF** — it invalidates the ROBLOSECURITY session server-side. For a harmless CSRF probe use an endpoint that requires CSRF but has no side effect, or skip mutation calls entirely. A logout probe on 2026-12-24 invalidated the test cookie; the session must be re-exported from the browser/app when needed.

## Using cookie with Delta on VMOS cloud phone (login by cookie)

1. Cookie works for web/API endpoints; the Delta app's own UI login uses username/password or auth ticket, not a pasted cookie.
2. To inject a web session into an app WebView: in Frida (16.7.19) call `android.webkit.CookieManager.getInstance().setCookie("https://www.roblox.com", ".ROBLOSECURITY=" + cookie)` inside `Java.perform`, then reload the WebView / restart the app; or use an auth ticket (`auth.roblox.com/v1/authentication-ticket`) exchanged for `.ROBLOSECURITY`.
3. For API testing/differential BOLA/IDOR, cookie auth is simpler: `glue diff` config with account `headers.Cookie = ".ROBLOSECURITY=<normalized payload>"` (see `~/.vmoscloud/roblox/glue-real-config.json` shape). Cookie must be valid (fresh from login).

## BOLA/IDOR two-account matrix (procedure)

- Need **two valid Roblox cookies** (account A victim/test, account B attacker/test) from two accounts you control; store both outside repo.
- Run `glue diff` with `--config` containing accounts A/B (Cookie headers), requests like `GET /v1/users/authenticated`, `GET /v1/users/{id}/profile`, or public endpoints; read-back `verify` for state changes as in `api-re-glue` README.
- `glue diff` redacts Set-Cookie; never commit cookies/reports with tokens. Exit 1 on BOLA/IDOR verdicts.
- For real Roblox actions on another account, only test accounts you own/are authorized to test; unauthorized access to other users' accounts is out of scope.
## Proof-of-work challenge login (verified 2026-12-24, SwiftSolar9g5y)

Roblox web `POST https://auth.roblox.com/v2/login` may answer `403` with `rblx-challenge-type: proofofwork`, `rblx-challenge-id`, and base64 `rblx-challenge-metadata` (`sessionId`, `sharedParameters.genericChallengeId`). Flow (decoded from Roblox web `Challenge.js` / `ReactLogin.js`):

1. Get `x-csrf-token` from the first 403; retry login with it → proof-of-work headers.
2. `GET https://apis.roblox.com/proof-of-work-service/v1/pow-puzzle?sessionID=<sessionId>` → `artifacts` JSON `{N, A, T}` (N 1024-bit, T `400000`).
3. Solution = `A^(2^T) mod N` (`x=A; repeat T: x=x*x%N`, ~0.85 s in Python). Submit **decimal string** (hex → `answerCorrect:false, MalformedNumber`).
4. `POST .../proof-of-work-service/v1/pow-puzzle` `{sessionID, solution}` (+ CSRF) → `{"answerCorrect":true,"redemptionToken":"<uuid>"}`.
5. `POST https://apis.roblox.com/challenge/v1/continue` `{challengeId: genericChallengeId, challengeType:"proofofwork", challengeMetadata: JSON.stringify({redemptionToken, sessionId})}` → `200 {challengeType:""}`.
6. Retry `/v2/login` with headers `rblx-challenge-id`, `rblx-challenge-type: proofofwork`, `rblx-challenge-metadata: base64(JSON.stringify({redemptionToken, sessionId}))` → `200` + `.ROBLOSECURITY`.

Save the new cookie outside the repo (`~/.vmoscloud/roblox/accounts/<username>.json`, `cookie` field) and verify with `GET users.roblox.com/v1/users/authenticated`. The same Frida injection (step 2 above) then logs Delta in: logcat `onDataModelNotification() type:DID_LOG_IN data:{"username":...}` + `INIT_STATE_DONE_OK`. Login can be confirmed by allowing the process to re-login and reading that logcat line.

## Game join notes

- `gamejoin.roblox.com/v1/join-game` may require captcha for some places (`placeId=920587237` → `403 rblx-challenge-type: captchav2`); pick a place that returns a join script (`placeId=1818` → 200) and use the deep link:
  `am start -a android.intent.action.VIEW -d 'roblox://experiences/start?placeId=1818' -p com.roblox.client`.
- Success markers in logcat: `! Joining game` → `Handshake complete` → `Connection accepted` → `onGameLoaded() … placeId:1818`.
- Allowlist rule: only the 6 user-supplied clone accounts may be used; 5 fresh clones were `User is moderated` (403) and only a proof-of-work re-login produced a usable allowlisted session.
