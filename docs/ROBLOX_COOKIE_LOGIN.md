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