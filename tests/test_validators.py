import pytest

from fcw_py_pip.validators import AccountVerification, Desensitization, Tools, coerce_hex_bytes


def test_account_verification():
    assert AccountVerification.is_valid_email("user@example.com")
    assert not AccountVerification.is_valid_email("not-an-email")
    assert AccountVerification.is_valid_account("user_01")
    assert not AccountVerification.is_valid_account("ab")
    assert AccountVerification.is_valid_password("Password1")
    assert not AccountVerification.is_valid_password("password")


def test_email_blacklist_override():
    assert AccountVerification.is_email_blacklisted("user@blocked.example.com", ["blocked.example.com"])
    assert not AccountVerification.is_valid_email_with_blacklist(
        "user@blocked.example.com", ["blocked.example.com"]
    )


def test_desensitization():
    assert Desensitization.email("username@example.com") == "us******me@example.com"
    assert Desensitization.account("abcdef") == "ab******ef"
    assert Desensitization.text("abcdefgh", prefix=2, suffix=2) == "ab******gh"


def test_markdown_sanitize_removes_script():
    html = Tools.sanitize_md_content("<p>hello</p><script>alert(1)</script>")
    assert "<p>hello</p>" in html
    assert "script" not in html


def test_coerce_hex_bytes():
    assert coerce_hex_bytes("0102") == b"\x01\x02"
    assert coerce_hex_bytes({"__bytes__": "AQ=="}) == b"\x01"
    assert coerce_hex_bytes(None) is None
    with pytest.raises(ValueError):
        coerce_hex_bytes(123)
