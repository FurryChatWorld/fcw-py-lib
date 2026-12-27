import pytest
from fastapi import Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient

from fcw_py_lib.api import apikey as apikey_api
from fcw_py_lib.api_response import ApiResponse
from fcw_py_lib.settings import ACCESS_TOKEN_COOKIE


class _FakeApiKeyService:
    def __init__(self):
        self.calls = []

    def create_key_service(self, account, data):
        self.calls.append(("create", account, data))
        return ApiResponse.success(
            "创建 API Key 成功",
            {
                "id": 1,
                "name": data.name,
                "description": data.description,
                "owner_id": account,
                "key_prefix": "fcw-test-ak",
                "key": "fcw-test-ak-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "scopes": data.scopes,
                "is_active": True,
                "is_revoked": False,
                "expires_at": None,
                "created_at": 1000,
                "last_used_at": None,
                "revoked_at": None,
            },
        )

    def list_keys_service(self, account):
        self.calls.append(("list", account))
        return ApiResponse.success("获取 API Key 列表成功", [])

    def get_key_service(self, account, key_id):
        self.calls.append(("get", account, key_id))
        return ApiResponse.success(
            "获取 API Key 成功",
            {
                "id": key_id,
                "name": "测试",
                "description": None,
                "owner_id": account,
                "key_prefix": "fcw-test-ak",
                "scopes": [],
                "is_active": True,
                "is_revoked": False,
                "expires_at": None,
                "created_at": 1000,
                "last_used_at": None,
                "revoked_at": None,
            },
        )

    def revoke_key_service(self, account, key_id):
        self.calls.append(("revoke", account, key_id))
        return ApiResponse.success("撤销 API Key 成功", {"status": True})


class _FakeJwtService:
    def __init__(self, account="alice"):
        self.account = account

    def verify_token_service(self, token):
        if token != "good-token":
            return ApiResponse.error(
                "Token.Verify.ErrorAccount",
                "Token 验证失败",
                code=401,
                data={"status": False},
            )
        return ApiResponse.success(
            "Token 验证成功",
            {"status": True, "account": self.account, "outTime": 900},
        )


@pytest.fixture
def fake_service(monkeypatch):
    fake = _FakeApiKeyService()
    monkeypatch.setattr(apikey_api, "api_key_service", fake)
    return fake


@pytest.fixture
def client(fake_service):
    app = FastAPI()
    app.include_router(apikey_api.router)
    app.dependency_overrides[apikey_api.get_current_admin_account] = lambda: "alice"
    return TestClient(app), fake_service


def test_create_api_key(client):
    test_client, fake = client
    response = test_client.post(
        "/api/v1/apikey",
        json={"name": " 默认 Key ", "description": "备注", "scopes": ["read", "read"], "expires_in": 3600},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["state"] == "success"
    assert body["data"]["key"] == "fcw-test-ak-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    assert body["data"]["scopes"] == ["read"]
    call = fake.calls[0]
    assert call[0] == "create"
    assert call[1] == "alice"
    assert call[2].name == "默认 Key"


@pytest.mark.parametrize("payload", [{}, {"name": " "}, {"name": "a", "expires_in": 0}, {"name": "a", "scopes": [""]}])
def test_create_api_key_validation_error(client, payload):
    test_client, fake = client
    response = test_client.post("/api/v1/apikey", json=payload)
    assert response.status_code == 422
    assert fake.calls == []


def test_list_api_keys(client):
    test_client, fake = client
    response = test_client.get("/api/v1/apikey")
    assert response.status_code == 200
    assert response.json()["data"] == []
    assert fake.calls[0] == ("list", "alice")


def test_get_api_key(client):
    test_client, fake = client
    response = test_client.get("/api/v1/apikey/12")
    assert response.status_code == 200
    assert response.json()["data"]["id"] == 12
    assert fake.calls[0] == ("get", "alice", 12)


def test_revoke_api_key(client):
    test_client, fake = client
    response = test_client.post("/api/v1/apikey/12/revoke")
    assert response.status_code == 200
    assert response.json()["data"] == {"status": True}
    assert fake.calls[0] == ("revoke", "alice", 12)


def test_current_account_from_cookie(monkeypatch, fake_service):
    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService(account="admin"))
    app = FastAPI()
    app.include_router(apikey_api.router)
    test_client = TestClient(app)

    test_client.cookies.set(ACCESS_TOKEN_COOKIE, "good-token")
    response = test_client.get("/api/v1/apikey")
    assert response.status_code == 200
    assert fake_service.calls[0] == ("list", "admin")


def test_current_account_from_bearer_header(monkeypatch, fake_service):
    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService(account="admin"))
    app = FastAPI()
    app.include_router(apikey_api.router)
    test_client = TestClient(app)

    response = test_client.get("/api/v1/apikey", headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 200
    assert fake_service.calls[0] == ("list", "admin")


def test_current_admin_rejects_non_admin(monkeypatch, fake_service):
    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService(account="alice"))
    app = FastAPI()
    app.include_router(apikey_api.router)
    test_client = TestClient(app)

    response = test_client.get("/api/v1/apikey", headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "API.Access.Denied"
    assert fake_service.calls == []


def test_current_admin_honors_admin_list(monkeypatch, fake_service):
    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService(account="bob"))
    monkeypatch.setattr(apikey_api.settings, "ADMIN_PERMISSION_LIST", ["admin", "bob"])
    app = FastAPI()
    app.include_router(apikey_api.router)
    test_client = TestClient(app)

    response = test_client.get("/api/v1/apikey", headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 200
    assert fake_service.calls[0] == ("list", "bob")


def test_current_account_missing_token(monkeypatch, fake_service):
    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService())
    app = FastAPI()
    app.include_router(apikey_api.router)
    test_client = TestClient(app)

    response = test_client.get("/api/v1/apikey")
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "Token.Verify.ErrorAccount"


def test_current_account_invalid_token(monkeypatch, fake_service):
    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService())
    app = FastAPI()
    app.include_router(apikey_api.router)
    test_client = TestClient(app)

    response = test_client.get("/api/v1/apikey", headers={"Authorization": "Bearer bad-token"})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "Token.Verify.ErrorAccount"


class _FakeVerifyService:
    def __init__(self):
        self.calls = []

    def verify_key_service(self, raw_key, required_scopes=None):
        self.calls.append((raw_key, required_scopes))
        if not raw_key:
            return ApiResponse.error("ApiKey.Missing", "缺少 API Key", code=401)
        if raw_key != "good-key":
            return ApiResponse.error("ApiKey.Invalid", "API Key 无效", code=401)
        return ApiResponse.success(
            "API Key 验证成功",
            {
                "key_id": 1,
                "owner_id": "alice",
                "name": "测试 Key",
                "scopes": ["read", "write"],
                "expires_at": None,
            },
        )


@pytest.fixture
def verify_fake(monkeypatch):
    fake = _FakeVerifyService()
    monkeypatch.setattr(apikey_api, "api_key_service", fake)
    return fake


def test_require_api_key_with_x_api_key(verify_fake):
    dependency = apikey_api.create_api_key_dependency(required_scopes=["read"])
    app = FastAPI()

    @app.get("/protected")
    async def protected(key_info: dict = Depends(dependency)):
        return key_info

    response = TestClient(app).get("/protected", headers={"X-API-Key": "good-key"})
    assert response.status_code == 200
    assert response.json()["owner_id"] == "alice"
    assert verify_fake.calls[-1] == ("good-key", ["read"])


def test_require_api_key_with_bearer(verify_fake):
    dependency = apikey_api.create_api_key_dependency()
    app = FastAPI()

    @app.get("/protected")
    async def protected(key_info: dict = Depends(dependency)):
        return key_info

    response = TestClient(app).get("/protected", headers={"Authorization": "Bearer good-key"})
    assert response.status_code == 200
    assert response.json()["key_id"] == 1
    assert verify_fake.calls[-1] == ("good-key", None)


def test_require_api_key_missing(verify_fake):
    dependency = apikey_api.create_api_key_dependency()
    app = FastAPI()

    @app.get("/protected")
    async def protected(key_info: dict = Depends(dependency)):
        return key_info

    response = TestClient(app).get("/protected")
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "ApiKey.Missing"


def test_require_api_key_invalid(verify_fake):
    dependency = apikey_api.create_api_key_dependency()
    app = FastAPI()

    @app.get("/protected")
    async def protected(key_info: dict = Depends(dependency)):
        return key_info

    response = TestClient(app).get("/protected", headers={"X-API-Key": "bad-key"})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "ApiKey.Invalid"


def test_require_api_key_ignores_non_bearer_authorization(verify_fake):
    dependency = apikey_api.create_api_key_dependency()
    app = FastAPI()

    @app.get("/protected")
    async def protected(key_info: dict = Depends(dependency)):
        return key_info

    response = TestClient(app).get("/protected", headers={"Authorization": "Basic good-key"})
    assert response.status_code == 401
    assert response.json()["detail"]["code"] == "ApiKey.Missing"


def test_require_api_key_with_custom_header(verify_fake):
    dependency = apikey_api.create_api_key_dependency(header_name="X-Custom-Key")
    app = FastAPI()

    @app.get("/protected")
    async def protected(key_info: dict = Depends(dependency)):
        return key_info

    response = TestClient(app).get("/protected", headers={"X-Custom-Key": "good-key"})
    assert response.status_code == 200
    assert verify_fake.calls[-1] == ("good-key", None)


def test_create_router_with_custom_owner_dependency(fake_service):
    app = FastAPI()
    app.include_router(apikey_api.create_apikey_router(owner_dependency=lambda: "custom-owner"))
    response = TestClient(app).get("/api/v1/apikey")
    assert response.status_code == 200
    assert fake_service.calls[0] == ("list", "custom-owner")
