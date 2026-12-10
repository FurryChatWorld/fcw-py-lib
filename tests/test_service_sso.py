from types import SimpleNamespace

from fcw_py_lib.service import sso as sso_module


def _request(headers: dict):
    return SimpleNamespace(headers=headers)


def test_use_secure_cookie_explicit(monkeypatch):
    monkeypatch.setattr(sso_module, "COOKIE_SECURE", "true")
    assert sso_module._use_secure_cookie() is True

    monkeypatch.setattr(sso_module, "COOKIE_SECURE", "false")
    assert sso_module._use_secure_cookie() is False


def test_use_secure_cookie_falls_back_to_environment(monkeypatch):
    monkeypatch.setattr(sso_module, "COOKIE_SECURE", None)

    monkeypatch.setattr(sso_module, "ENVIRONMENT", "production")
    assert sso_module._use_secure_cookie() is True

    monkeypatch.setattr(sso_module, "ENVIRONMENT", "development")
    assert sso_module._use_secure_cookie() is False


def test_cookie_domain(monkeypatch):
    monkeypatch.setattr(sso_module, "ROOT_DOMAIN", "example.com")
    monkeypatch.setattr(sso_module, "COOKIE_SECURE", "true")
    assert sso_module._cookie_domain() == "example.com"

    monkeypatch.setattr(sso_module, "COOKIE_SECURE", "false")
    assert sso_module._cookie_domain() is None


def test_request_origin_accepts_whitelisted_origin(monkeypatch):
    monkeypatch.setattr(sso_module, "ALLOW_ORIGINS", ["https://app.example.com"])
    request = _request({"origin": "https://app.example.com/"})
    assert sso_module._request_origin(request) == "https://app.example.com"


def test_request_origin_falls_back_to_referer(monkeypatch):
    monkeypatch.setattr(sso_module, "ALLOW_ORIGINS", ["https://app.example.com"])
    request = _request({"referer": "https://app.example.com/some/page?x=1"})
    assert sso_module._request_origin(request) == "https://app.example.com"


def test_request_origin_rejects_unknown(monkeypatch):
    monkeypatch.setattr(sso_module, "ALLOW_ORIGINS", ["https://app.example.com"])
    assert sso_module._request_origin(None) is None
    assert sso_module._request_origin(_request({"origin": "https://evil.example.com"})) is None
    assert sso_module._request_origin(_request({"referer": "https://evil.example.com/x"})) is None


def test_callback_url_for_origin():
    assert sso_module._callback_url_for_origin(None) is None
    assert sso_module._callback_url_for_origin("https://app.example.com") == "https://app.example.com/callback"


def test_is_allowed_callback_url(monkeypatch):
    monkeypatch.setattr(sso_module, "ALLOW_ORIGINS", ["https://app.example.com"])
    assert sso_module._is_allowed_callback_url(None) is False
    assert sso_module._is_allowed_callback_url("https://app.example.com/login") is False
    assert sso_module._is_allowed_callback_url("https://app.example.com/callback/") is True
    assert sso_module._is_allowed_callback_url("https://evil.example.com/callback") is False
