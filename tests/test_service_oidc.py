import httpx
import pytest

from fcw_py_lib.service import oidc as oidc_module
from fcw_py_lib.service.oidc import OIDCClientError, OIDCClientService


def _service() -> OIDCClientService:
    return OIDCClientService(
        sso_url="https://sso.example.com/",
        client_id="FCW-Test",
        client_secret="secret",
        redirect_uri="https://api.example.com/api/v1/callback",
        issuer="https://sso.example.com",
    )


def test_create_code_verifier_is_urlsafe_and_long_enough():
    verifier = OIDCClientService.create_code_verifier()
    assert len(verifier) >= 43
    assert all(c.isalnum() or c in "-_" for c in verifier)


def test_create_code_challenge_matches_rfc7636_example():
    verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert OIDCClientService.create_code_challenge(verifier) == "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def test_service_normalizes_urls():
    service = _service()
    assert service.sso_url == "https://sso.example.com"
    assert service.issuer == "https://sso.example.com"
    assert service._url("/oauth/token") == "https://sso.example.com/oauth/token"
    assert service._client_auth() == ("FCW-Test", "secret")


def test_pick_key():
    keys = [{"kid": "a"}, {"kid": "b"}]
    assert OIDCClientService._pick_key([], "a") is None
    assert OIDCClientService._pick_key(keys, "b") == {"kid": "b"}
    assert OIDCClientService._pick_key(keys, "missing") is None
    assert OIDCClientService._pick_key([{"kid": "only"}], None) == {"kid": "only"}
    assert OIDCClientService._pick_key(keys, None) is None


def test_normalize_introspect():
    assert OIDCClientService._normalize_introspect({"status_code": 401}) == {"active": False}
    assert OIDCClientService._normalize_introspect("not-a-dict") == {"active": False}
    assert OIDCClientService._normalize_introspect({"active": True, "sub": "u"}) == {"active": True, "sub": "u"}


def test_cache_key_is_sha256_hex():
    key = OIDCClientService._cache_key("token")
    assert len(key) == 64
    assert key == OIDCClientService._cache_key("token")


async def test_introspect_uses_cache(monkeypatch):
    monkeypatch.setattr(oidc_module, "OIDC_INTROSPECT_CACHE_TTL", 30)
    calls = {"n": 0}

    async def fake_post_form(*args, **kwargs):
        calls["n"] += 1
        return {"active": True, "sub": "u1"}

    monkeypatch.setattr(oidc_module.Requested, "post_form", fake_post_form)
    service = _service()

    assert (await service.introspect("token"))["active"] is True
    assert (await service.introspect("token"))["active"] is True
    assert calls["n"] == 1

    service._cache_delete("token")
    await service.introspect("token")
    assert calls["n"] == 2


async def test_introspect_disabled_cache(monkeypatch):
    monkeypatch.setattr(oidc_module, "OIDC_INTROSPECT_CACHE_TTL", 0)
    calls = {"n": 0}

    async def fake_post_form(*args, **kwargs):
        calls["n"] += 1
        return {"active": True}

    monkeypatch.setattr(oidc_module.Requested, "post_form", fake_post_form)
    service = _service()

    await service.introspect("token")
    await service.introspect("token")
    assert calls["n"] == 2


async def test_start_authorization_extracts_sid(monkeypatch):
    async def fake_get_redirect(url, params=None, headers=None):
        assert url.endswith("/oauth/authorize")
        assert params["code_challenge_method"] == "S256"
        return httpx.Response(302, headers={"location": "https://sso.example.com/login?sid=abc123"})

    monkeypatch.setattr(oidc_module.Requested, "get_redirect", fake_get_redirect)
    sid = await _service().start_authorization(state="s" * 12, nonce="n" * 32, code_verifier="v" * 43)
    assert sid == "abc123"


async def test_start_authorization_reports_error(monkeypatch):
    async def fake_get_redirect(url, params=None, headers=None):
        return httpx.Response(
            302,
            headers={"location": "https://sso.example.com/login?error=access_denied&error_description=no"},
        )

    monkeypatch.setattr(oidc_module.Requested, "get_redirect", fake_get_redirect)
    with pytest.raises(OIDCClientError) as exc:
        await _service().start_authorization(state="s" * 12, nonce="n" * 32, code_verifier="v" * 43)
    assert exc.value.error == "access_denied"


async def test_exchange_code_success(monkeypatch):
    async def fake_post_form(*args, **kwargs):
        return {"access_token": "at", "refresh_token": "rt", "expires_in": 900}

    monkeypatch.setattr(oidc_module.Requested, "post_form", fake_post_form)
    result = await _service().exchange_code("code", "verifier")
    assert result["access_token"] == "at"


async def test_exchange_code_failure(monkeypatch):
    async def fake_post_form(*args, **kwargs):
        return {"status_code": 400, "error": "invalid_grant", "message": "bad code"}

    monkeypatch.setattr(oidc_module.Requested, "post_form", fake_post_form)
    with pytest.raises(OIDCClientError) as exc:
        await _service().exchange_code("code", "verifier")
    assert exc.value.error == "invalid_grant"
    assert str(exc.value) == "bad code"
