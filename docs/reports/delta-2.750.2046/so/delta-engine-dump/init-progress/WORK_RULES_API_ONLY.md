# Quy tắc vận hành (từ user, round 17): KHÔNG dùng screenshot/chụp ảnh, KHÔNG click/dò UI loằng ngoằng. Chỉ API.
# Lưu ý tránh ký tự ngoài ASCII để PowerShell đọc đúng.
# In-Roblox executor work (Delta):
# - Frida 16.7.19 venv: C:\Users\Tein\Downloads\api-re-glue\tools\frida16\venv\Scripts\python.exe
# - Phone: adb -s localhost:56935; frida-server167 on 0.0.0.0:27043, adb forward tcp:27043 tcp:27043
# - API login creds: ~/.vmoscloud/roblox/accounts/<user>.json includes username+password (saved), accounts-credentials.txt
# - App at Sign In screen; need automated API login (no screenshots): prefer Roblox auth API or Frida/WebView cookie injection - NOT manual clicks.
# - libroblox.so stripped; static VM anchors in init-progress/VM_HOOK_ROUND15.md (dispatch table 0x6579d88, VM context init 0x2270404/0x227051c, handlers 0x31c18cc/0x31c7328, typeerror helper 0x23f6090).
# - Frida Java.perform works via setImmediate on Delta; screenshot forbidden by user.
