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


def test_use_secure_cookie_empty_value_falls_back_to_environment(monkeypatch):
    monkeypatch.setattr(sso_module, "ENVIRONMENT", "production")
    for value in ("", "   "):
        monkeypatch.setattr(sso_module, "COOKIE_SECURE", value)
        assert sso_module._use_secure_cookie() is True

    monkeypatch.setattr(sso_module, "ENVIRONMENT", "development")
    monkeypatch.setattr(sso_module, "COOKIE_SECURE", "")
    assert sso_module._use_secure_cookie() is False


def test_cookie_secure_trims_and_accepts_truthy_values(monkeypatch):
    monkeypatch.setattr(sso_module, "COOKIE_SECURE", " YES ")
    assert sso_module._use_secure_cookie() is True

    monkeypatch.setattr(sso_module, "COOKIE_SECURE", "false")
    assert sso_module._use_secure_cookie() is False


async def test_account_resolver_async_override():
    calls = []

    async def resolver(access_token, claims):
        calls.append((access_token, claims))
        return "custom-account"

    service = sso_module.SsoService(account_resolver=resolver)
    result = await service._resolve_account("token", {"sub": "s1"})

    assert result == "custom-account"
    assert calls == [("token", {"sub": "s1"})]


async def test_account_resolver_sync_override():
    service = sso_module.SsoService(account_resolver=lambda token, claims: "sync-account")
    assert await service._resolve_account("token", {}) == "sync-account"


async def test_default_account_resolution_prefers_preferred_username(monkeypatch):
    async def fake_userinfo(_token):
        return {"sub": "s1", "preferred_username": "alice"}

    monkeypatch.setattr(sso_module.oidc_service, "get_userinfo", fake_userinfo)
    service = sso_module.SsoService()

    assert await service._resolve_account("token", {"sub": "s1"}) == "alice"


async def test_default_account_resolution_falls_back_to_introspection(monkeypatch):
    async def fake_userinfo(_token):
        return {"sub": "s1"}

    def fake_introspect(_token):
        return {"active": True, "sub": "s1", "account": "alice"}

    monkeypatch.setattr(sso_module.oidc_service, "get_userinfo", fake_userinfo)
    monkeypatch.setattr(sso_module.oidc_service, "introspect_sync", fake_introspect)
    service = sso_module.SsoService()

    assert await service._resolve_account("token", {"sub": "s1"}) == "alice"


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
