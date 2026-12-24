"""verify_vmoscloud_cloudphone.py -- Offline checks for the VMOSCloud ARM64 cloud-phone adapter.

No network, no credentials: uses an injected transport to assert the V2 signing
headers, JSON compaction, response unwrapping, error handling, destructive guard,
SSH command parsing, and credential sanitization.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "integrations"))

import vmoscloud_cloudphone as vm  # noqa: E402


def check_signing_vector() -> None:
    # sha256("secret" + "1700000000" + "/vcpcloud/api/padApi/userPadList" + '{"page":1}')
    expected = hashlib.sha256(b'secret1700000000/vcpcloud/api/padApi/userPadList{"page":1}').hexdigest()
    assert vm.sign_request("secret", "1700000000", "/vcpcloud/api/padApi/userPadList", '{"page":1}') == expected
    body, headers = vm.build_request("AKID", "secret", "/vcpcloud/api/padApi/userPadList", {"page": 1, "name": "A B"}, "1700000000")
    assert body == b'{"page":1,"name":"A B"}'
    assert headers["X-Access-Key"] == "AKID"
    assert headers["X-Timestamp"] == "1700000000"
    assert headers["Content-Type"] == "application/json"
    assert headers["X-Sign"] == vm.sign_request("secret", "1700000000", "/vcpcloud/api/padApi/userPadList", body.decode())


def check_call_contract() -> None:
    seen: dict[str, object] = {}

    def fake_transport(method: str, url: str, headers: dict[str, str], body: bytes) -> bytes:
        seen.update(method=method, url=url, headers=headers, body=body)
        return json.dumps({"code": 200, "msg": "success", "data": {"padCode": "P1"}}).encode()

    original = vm.load_credentials
    vm.load_credentials = lambda: ("AK_TEST", "SK_TEST", "https://api.example.test")  # type: ignore[assignment]
    try:
        data = vm.call("devices", {"page": 1}, transport=fake_transport)
        assert data == {"padCode": "P1"}
        assert seen["method"] == "POST"
        assert seen["url"] == "https://api.example.test/vcpcloud/api/padApi/userPadList"
        assert seen["body"] == b'{"page":1}'
        assert seen["headers"]["X-Access-Key"] == "AK_TEST"
        # unknown endpoint rejected before any transport call
        try:
            vm.call("not_a_real_endpoint", transport=fake_transport)
        except vm.VMOSError:
            pass
        else:
            raise AssertionError("unknown endpoint accepted")
        # destructive endpoint refused without confirm
        try:
            vm.call("restart", {"padCodes": ["P1"]}, transport=fake_transport)
        except vm.VMOSError:
            pass
        else:
            raise AssertionError("destructive endpoint ran without confirm")
        # API error code surfaces as VMOSError
        def err_transport(method: str, url: str, headers: dict[str, str], body: bytes) -> bytes:
            return json.dumps({"code": 401, "msg": "bad sign"}).encode()

        try:
            vm.call("devices", {}, transport=err_transport)
        except vm.VMOSError as exc:
            assert "401" in str(exc)
        else:
            raise AssertionError("non-200 code accepted")
    finally:
        vm.load_credentials = original


def check_adb_parsing_and_sanitize() -> None:
    parsed = vm.parse_ssh_command("ssh -oStrictHostKeyChecking=accept-new s@198.51.100.7 -p 2222 -L 41000:localhost:1 -Nf")
    assert parsed == {"user": "s", "host": "198.51.100.7", "port": 2222, "local_port": 41000, "remote_host": "localhost", "remote_port": 1}
    safe = vm._sanitize_adb_info({"padCode": "P1", "key": "SECRET", "command": "ssh u@h -p 22"})
    assert "key" not in safe and safe["padCode"] == "P1"


def main() -> int:
    check_signing_vector()
    check_call_contract()
    check_adb_parsing_and_sanitize()
    print("PASS=True")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
