import pytest

from fcw_py_lib.validators import AccountVerification, Desensitization, Tools, coerce_hex_bytes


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


def test_markdown_sanitize_strips_class_id_style_by_default():
    html = Tools.sanitize_md_content('<span class="x" id="y" style="color:red">hi</span>')
    assert "class=" not in html
    assert "id=" not in html
    assert "style=" not in html
    assert "hi" in html


def test_markdown_sanitize_supports_custom_allowlists():
    html = Tools.sanitize_md_content(
        '<span class="x">hi</span><a href="ftp://example.com/file">file</a>',
        allowed_attributes={"span": ["class"], "a": ["href"]},
        allowed_protocols=["http", "https", "mailto", "ftp"],
    )
    assert '<span class="x">hi</span>' in html
    assert 'href="ftp://example.com/file"' in html

    restricted = Tools.sanitize_md_content("<b>x</b><i>y</i>", allowed_tags=["b"])
    assert "<b>x</b>" in restricted
    assert "<i>" not in restricted


def test_coerce_hex_bytes():
    assert coerce_hex_bytes("0102") == b"\x01\x02"
    assert coerce_hex_bytes({"__bytes__": "AQ=="}) == b"\x01"
    assert coerce_hex_bytes(None) is None
    with pytest.raises(ValueError):
        coerce_hex_bytes(123)
