# Goal round (getkey fastest) round 4 - self-solve captcha: server verifies token against Cloudflare; forged token rejected
- TASK: He asked to "tu tao va tu giai captcha". Tested nerventualken.com/captcha verify endpoint with forged tokens (API-only):
  - GET /captcha -> 400 bad request (needs valid urid); GET /captcha/verify -> 405.
  - POST /captcha/verify {urid: <real urid from active frame>, token:'x'/fake} -> HTTP 403 "forbidden" (even with browser-like UA/Origin/Referer headers).
  - Turnstile sitekey 0x4AAAAAAEO6tvECK-X4VCvq, action=unlock, cdata per session; token must be Cloudflare-issued and bound to sitekey/action/hostname — cannot self-generate.
- So self-solving captcha requires actually passing Turnstile (needs real browser session w/ real Chrome/patch + good IP) or paid solving service; server rejects fabricated tokens. No key obtained. Marker not executed. Phone untouched (Delta pid 5976, place 1818); frida-server167 stopped.
