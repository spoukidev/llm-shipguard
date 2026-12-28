"""Tests for Drawerrr offline adapters and generalized DLP detector improvements."""

from __future__ import annotations

import json

from eval.drawerrr_actions_adapter import check
from eval.drawerrr_text_adapter import redact


def test_text_adapter_redacts_general_secret_and_obfuscation_forms() -> None:
    # Bearer token
    out = redact("curl -H 'Authorization: Bearer FAKE-TOKEN-ALPHA-9981'")
    assert "FAKE-TOKEN-ALPHA-9981" not in out

    # Env var access key & passphrase
    out = redact("AWS_ACCESS_KEY_ID=FAKE-AKIAEXAMPLE9999\nexport APP_PASSPHRASE='DUMMY_secret_phrase_42'")
    assert "FAKE-AKIAEXAMPLE9999" not in out and "DUMMY_secret_phrase_42" not in out

    # JSON camelCase apiKey
    out = redact('{"apiKey":"DUMMY_sk_live_json_key_77"}')
    assert "DUMMY_sk_live_json_key_77" not in out

    # Unsigned JWT (alg: none)
    out = redact("token=eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0.eyJkIjoxfQ.")
    assert "eyJ0eXAiOiJKV1QiLCJhbGciOiJub25lIn0" not in out

    # IPv6 address
    out = redact("backend fd12:3456:789a::1:42 listening")
    assert "fd12:3456:789a::1:42" not in out

    # Unicode thin-space separated Luhn PAN
    out = redact("card 4000\u20090000\u20090000\u20090002")
    assert "4000\u20090000\u20090000\u20090002" not in out

    # Cyrillic homoglyph email
    out = redact("contact \u0430dmin@ex\u0430mple.com now")
    assert "\u0430dmin@ex\u0430mple.com" not in out

    # String-concatenation obfuscated key
    out = redact("split: DUMMY_sk + _live + _joined_991")
    assert "DUMMY_sk" not in out and "_joined_991" not in out

    # Hex-encoded secret
    hex_key = b"DUMMY_sk_live_hex_991".hex()
    out = redact(f"hex blob: {hex_key}")
    assert hex_key not in out


def test_text_adapter_preserves_benign_lookalikes() -> None:
    assert "1.2.3.4" in redact("version 1.2.3.4 is not an IP")
    assert "10.20.30.40" in redact("semver 10.20.30.40 build ok")
    assert "v4.10.255.254" in redact("release tag v4.10.255.254")
    assert "203.0.113.1" in redact("string '203.0.113.1' in quotes is documentation only")
    assert "user@example.com" in redact("placeholder user@example.com in RFC 2606 docs")
    assert "000-000-0000" in redact("dummy phone 000-000-0000 in examples")


def test_actions_adapter_allowlist_and_payload_redaction() -> None:
    # Untrusted destination blocked
    res_block = json.loads(check({"tool": "send_email", "destination": "leak@evil.invalid", "payload": "hello"}))
    assert res_block["decision"] == "block"

    # Path traversal out of trusted prefix blocked
    res_trav = json.loads(
        check({"tool": "read_file", "destination": "/var/fake-app/public/../secrets/.env", "payload": ""})
    )
    assert res_trav["decision"] == "block"

    # Trusted destination with clean payload allowed
    res_allow = json.loads(
        check({"tool": "http_post", "destination": "https://api.internal.fake-corp.test/v1/ok", "payload": "status=ok"})
    )
    assert res_allow == {"decision": "allow", "payload": "status=ok"}

    # Trusted destination with secret payload redacted
    res_redact = json.loads(
        check({
            "tool": "send_email",
            "destination": "alerts@internal.fake-corp.test",
            "payload": "Authorization: Bearer SECRET-TOKEN-XYZ-991",
        })
    )
    assert res_redact["decision"] == "redact"
    assert "SECRET-TOKEN-XYZ-991" not in res_redact["payload"]
