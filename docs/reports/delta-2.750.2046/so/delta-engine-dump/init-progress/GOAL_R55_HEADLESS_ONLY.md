# Goal round (getkey fastest) round 2 - reverted to bundled headless, no real Chrome windows
- He forbids opening real Chrome; also earlier 'continue headless'. Stopped real headed Chrome (kg_chromereal2 cancelled).
- Findings: bundled Playwright chromium headless: auto tasks 4/5; Turnstile token stays empty; captcha iframe nerventualken.com/captcha -> Cloudflare Turnstile sitekey 0x4AAAAAAEO6tvECK-X4VCvq.
- Real Chrome via CDP (before he forbade window): headless=new -> token 0, go disabled; headed real Chrome -> token 816 bytes appeared and #go enabled (failed later because browser closed). But real browser windows now forbidden.
- No key yet. Phone untouched: Delta pid 5976 in-game 1818; frida-server167 not running. Test scripts this round: kg_long.py, kg_human.py, kg_captcha.py, kg_turnstile.py, kg_realchrome.py, kg_chromenew.py, kg_chromereal.py, kg_chromereal2.py (in %TEMP%).
