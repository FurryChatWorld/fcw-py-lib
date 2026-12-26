import ipaddress

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import JSONResponse
from fastapi.testclient import TestClient

from fcw_py_lib import middleware as mw


def _scope(peer: str, headers: dict | None = None) -> dict:
    return {
        "type": "http",
        "client": (peer, 12345),
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
    }


@pytest.fixture
def trusted_proxy(monkeypatch):
    monkeypatch.setattr(
        mw,
        "_TRUSTED_PROXY_NETWORKS",
        [
            ipaddress.ip_network("127.0.0.1/32"),
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("2001:db8::/32"),
        ],
    )


@pytest.fixture
def no_trusted_proxy(monkeypatch):
    monkeypatch.setattr(mw, "_TRUSTED_PROXY_NETWORKS", [])


def test_normalize_ip():
    assert mw._normalize_ip(" 1.2.3.4 ") == "1.2.3.4"
    assert mw._normalize_ip("::ffff:1.2.3.4") == "1.2.3.4"
    assert mw._normalize_ip("2001:db8::1") == "2001:db8::1"
    assert mw._normalize_ip("not-an-ip") is None
    assert mw._normalize_ip("999.1.1.1") is None


def test_untrusted_peer_ignores_forwarded_headers(no_trusted_proxy):
    scope = _scope("203.0.113.9", {"x-real-ip": "1.1.1.1", "x-forwarded-for": "2.2.2.2"})
    assert mw.get_client_ip(scope) == "203.0.113.9"


def test_trusted_peer_prefers_x_real_ip(trusted_proxy):
    scope = _scope("127.0.0.1", {"x-real-ip": "1.1.1.1", "x-forwarded-for": "2.2.2.2"})
    assert mw.get_client_ip(scope) == "1.1.1.1"


def test_trusted_peer_skips_trusted_hops_in_xff(trusted_proxy):
    scope = _scope("10.0.0.5", {"x-forwarded-for": "1.1.1.1, 10.0.0.2, 10.0.0.3"})
    assert mw.get_client_ip(scope) == "1.1.1.1"


def test_trusted_peer_with_only_trusted_hops_uses_first(trusted_proxy):
    scope = _scope("10.0.0.5", {"x-forwarded-for": "10.0.0.1, 10.0.0.2"})
    assert mw.get_client_ip(scope) == "10.0.0.1"


def test_invalid_x_real_ip_falls_back_to_xff(trusted_proxy):
    scope = _scope("127.0.0.1", {"x-real-ip": "garbage", "x-forwarded-for": "3.3.3.3"})
    assert mw.get_client_ip(scope) == "3.3.3.3"


def test_ipv4_mapped_peer_is_normalized(trusted_proxy):
    scope = _scope("::ffff:127.0.0.1", {"x-real-ip": "4.4.4.4"})
    assert mw.get_client_ip(scope) == "4.4.4.4"


def test_no_client_falls_back_to_unknown():
    assert mw.get_client_ip({"type": "http", "headers": []}) == "unknown"


def test_resolve_forwarded_ip_prefers_real_ip_without_trust_check(no_trusted_proxy):
    headers = {"x-real-ip": "5.5.5.5", "x-forwarded-for": "6.6.6.6"}
    assert mw.resolve_forwarded_ip(headers) == "5.5.5.5"


def test_resolve_forwarded_ip_uses_first_valid_xff(no_trusted_proxy):
    headers = {"x-forwarded-for": "bad, 7.7.7.7, 8.8.8.8"}
    assert mw.resolve_forwarded_ip(headers) == "7.7.7.7"


def test_resolve_forwarded_ip_falls_back():
    assert mw.resolve_forwarded_ip({}, fallback="9.9.9.9") == "9.9.9.9"
    assert mw.resolve_forwarded_ip({}) == "-"


def _security_headers_app(**middleware_kwargs) -> FastAPI:
    app = FastAPI()
    app.add_middleware(mw.SecurityHeadersMiddleware, **middleware_kwargs)

    @app.get("/ok")
    async def ok():
        return JSONResponse({"ok": True}, headers={"X-Frame-Options": "SAMEORIGIN"})

    @app.get("/error")
    async def error():
        raise HTTPException(status_code=401, detail="unauthorized")

    return app


def test_security_headers_default_on_normal_and_error_response():
    client = TestClient(_security_headers_app())
    for path in ("/ok", "/error"):
        resp = client.get(path)
        assert resp.headers["X-Content-Type-Options"] == "nosniff"
        assert resp.headers["Referrer-Policy"] == "no-referrer"
        assert resp.headers["Cache-Control"] == "no-store"
        assert "Strict-Transport-Security" not in resp.headers


def test_security_headers_preserves_route_header_and_adds_hsts_on_https():
    client = TestClient(_security_headers_app(), base_url="https://testserver")
    resp = client.get("/ok")
    assert resp.headers["X-Frame-Options"] == "SAMEORIGIN"
    assert resp.headers["Strict-Transport-Security"] == "max-age=31536000; includeSubDomains"


def test_security_headers_can_override_and_disable_hsts():
    app = _security_headers_app(headers={"X-Custom": "1"}, hsts=False)
    resp = TestClient(app, base_url="https://testserver").get("/ok")
    assert resp.headers["X-Custom"] == "1"
    assert "X-Content-Type-Options" not in resp.headers
    assert "Strict-Transport-Security" not in resp.headers


def _body_limit_app(**middleware_kwargs) -> FastAPI:
    app = FastAPI()
    app.add_middleware(mw.BodySizeLimitMiddleware, **middleware_kwargs)

    @app.post("/echo")
    async def echo(request: Request):
        body = await request.body()
        return {"size": len(body)}

    return app


def test_body_size_limit_allows_small_body():
    client = TestClient(_body_limit_app(max_bytes=64))
    resp = client.post("/echo", content=b"x" * 10)
    assert resp.status_code == 200
    assert resp.json() == {"size": 10}


def test_body_size_limit_rejects_large_content_length():
    client = TestClient(_body_limit_app(max_bytes=64))
    resp = client.post("/echo", content=b"x" * 200)
    assert resp.status_code == 413
    assert resp.json() == {
        "detail": {
            "state": "error",
            "code": "Request.Body.TooLarge",
            "message": "请求体过大",
            "data": None,
        }
    }


def test_body_size_limit_rejects_chunked_body():
    def gen():
        for _ in range(10):
            yield b"x" * 32

    client = TestClient(_body_limit_app(max_bytes=64))
    resp = client.post("/echo", content=gen())
    assert resp.status_code == 413
    assert resp.json()["detail"]["code"] == "Request.Body.TooLarge"


def test_body_size_limit_supports_custom_response_and_validates_limit():
    app = _body_limit_app(max_bytes=64, status_code=400, response_body={"error": "too big"})
    resp = TestClient(app).post("/echo", content=b"x" * 200)
    assert resp.status_code == 400
    assert resp.json() == {"error": "too big"}

    with pytest.raises(ValueError):
        mw.BodySizeLimitMiddleware(lambda scope, receive, send: None, max_bytes=0)
