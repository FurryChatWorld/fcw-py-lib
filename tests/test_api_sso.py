import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fcw_py_lib.api import sso as sso_api
from fcw_py_lib.settings import ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE


class _FakeSsoService:
    def __init__(self):
        self.calls = []

    async def get_sid_service(self, request=None):
        self.calls.append(("sid", request))
        return {"state": "success", "message": "ok", "code": 0, "data": {"sid": "sid-123"}}

    async def get_token_service(self, state=None, code=None, request=None):
        self.calls.append(("callback", state, code))
        return {"state": "success", "message": "ok", "code": 0, "data": {"access_token": "at"}}

    async def logout_service(self, refresh_token=None, access_token=None):
        self.calls.append(("logout", refresh_token, access_token))
        return {"state": "success", "message": "ok", "code": 0, "data": {"status": True}}

    async def get_token_refresh_service(self, refresh_token=None):
        self.calls.append(("refresh", refresh_token))
        return {"state": "success", "message": "ok", "code": 0, "data": {"access_token": "new-at"}}


@pytest.fixture
def client(monkeypatch):
    fake = _FakeSsoService()
    monkeypatch.setattr(sso_api, "sso_service", fake)
    app = FastAPI()
    app.include_router(sso_api.router)
    return TestClient(app), fake


def test_get_sid(client):
    test_client, fake = client
    response = test_client.get("/api/v1/sid")
    assert response.status_code == 200
    assert response.json()["data"]["sid"] == "sid-123"
    assert fake.calls[0][0] == "sid"


def test_callback(client):
    test_client, fake = client
    response = test_client.post(
        "/api/v1/callback",
        json={"state": "s" * 12, "code": "c" * 32},
    )
    assert response.status_code == 200
    assert response.json()["data"]["access_token"] == "at"
    assert fake.calls[0] == ("callback", "s" * 12, "c" * 32)


def test_callback_validation_error(client):
    test_client, _ = client
    response = test_client.post("/api/v1/callback", json={"state": "short", "code": "short"})
    assert response.status_code == 422


def test_logout_reads_cookies(client):
    test_client, fake = client
    test_client.cookies.set(ACCESS_TOKEN_COOKIE, "at")
    test_client.cookies.set(REFRESH_TOKEN_COOKIE, "rt")
    response = test_client.post("/api/v1/logout")
    assert response.status_code == 200
    assert response.json()["data"]["status"] is True
    assert fake.calls[0] == ("logout", "rt", "at")


def test_refresh_without_cookie_returns_raw_json(client):
    test_client, _ = client
    response = test_client.post("/api/v1/token/refresh")
    assert response.status_code == 400
    assert response.json() == {"error": "No refresh token found"}


def test_refresh_with_cookie(client):
    test_client, fake = client
    test_client.cookies.set(REFRESH_TOKEN_COOKIE, "rt")
    response = test_client.post("/api/v1/token/refresh")
    assert response.status_code == 200
    assert response.json()["data"]["access_token"] == "new-at"
    assert fake.calls[0] == ("refresh", "rt")


def test_create_sso_router_with_custom_service():
    fake = _FakeSsoService()
    app = FastAPI()
    app.include_router(sso_api.create_sso_router(sso_service=fake, prefix="/custom"))

    resp = TestClient(app).get("/custom/sid")
    assert resp.status_code == 200
    assert resp.json()["data"]["sid"] == "sid-123"
    assert fake.calls[0][0] == "sid"


def test_module_router_still_uses_module_singleton(monkeypatch):
    fake = _FakeSsoService()
    monkeypatch.setattr(sso_api, "sso_service", fake)
    app = FastAPI()
    app.include_router(sso_api.router)

    resp = TestClient(app).get("/api/v1/sid")
    assert resp.status_code == 200
    assert fake.calls[0][0] == "sid"
