import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fcw_py_lib.api import apikey as apikey_api
from fcw_py_lib.api import webhook as webhook_api
from fcw_py_lib.api_response import ApiResponse


def _webhook_data(webhook_id: int, **overrides):
    data = {
        "id": webhook_id,
        "name": "测试 Webhook",
        "description": "备注",
        "owner_id": "alice",
        "url": "https://example.com/hook",
        "events": ["message.created"],
        "is_active": True,
        "created_at": 1000,
        "updated_at": 1000,
    }
    data.update(overrides)
    return data


def _delivery_data(delivery_id: int = 1, **overrides):
    data = {
        "id": delivery_id,
        "webhook_id": 12,
        "event": "message.created",
        "payload": {"id": 1},
        "status": "success",
        "attempts": 1,
        "response_code": 200,
        "error": None,
        "created_at": 1000,
        "completed_at": 1001,
    }
    data.update(overrides)
    return data


class _FakeWebhookService:
    def __init__(self):
        self.calls = []

    def create_webhook_service(self, account, data):
        self.calls.append(("create", account, data))
        payload = _webhook_data(
            1,
            name=data.name,
            description=data.description,
            owner_id=account,
            url=data.url,
            events=data.events,
            is_active=data.is_active,
        )
        payload["secret"] = "whsec_created_secret"
        return ApiResponse.success("创建 Webhook 成功", payload)

    def list_webhooks_service(self, account):
        self.calls.append(("list", account))
        return ApiResponse.success("获取 Webhook 列表成功", [_webhook_data(1)])

    def get_webhook_service(self, account, webhook_id):
        self.calls.append(("get", account, webhook_id))
        return ApiResponse.success("获取 Webhook 成功", _webhook_data(webhook_id))

    def update_webhook_service(self, account, webhook_id, data):
        self.calls.append(("update", account, webhook_id, data))
        return ApiResponse.success(
            "更新 Webhook 成功",
            _webhook_data(
                webhook_id,
                name=data.name if data.name is not None else "测试 Webhook",
                description=data.description,
                is_active=data.is_active if data.is_active is not None else True,
            ),
        )

    def delete_webhook_service(self, account, webhook_id):
        self.calls.append(("delete", account, webhook_id))
        return ApiResponse.success("删除 Webhook 成功", {"status": True})

    def rotate_secret_service(self, account, webhook_id):
        self.calls.append(("rotate", account, webhook_id))
        return ApiResponse.success(
            "轮换 Webhook 密钥成功",
            {"webhook_id": webhook_id, "secret": "whsec_rotated_secret"},
        )

    def list_deliveries_service(self, account, webhook_id, limit=50):
        self.calls.append(("deliveries", account, webhook_id, limit))
        return ApiResponse.success("获取 Webhook 投递记录成功", [_delivery_data()])

    async def test_webhook_service(self, account, webhook_id):
        self.calls.append(("test", account, webhook_id))
        return ApiResponse.success(
            "发送 Webhook 测试事件完成",
            {
                "status": True,
                "delivery": _delivery_data(2, webhook_id=webhook_id, event="webhook.test"),
            },
        )


@pytest.fixture
def fake_service(monkeypatch):
    fake = _FakeWebhookService()
    monkeypatch.setattr(webhook_api, "webhook_service", fake)
    return fake


@pytest.fixture
def client(fake_service):
    app = FastAPI()
    app.include_router(webhook_api.router)
    app.dependency_overrides[webhook_api.get_current_admin_account] = lambda: "alice"
    return TestClient(app), fake_service


def test_create_webhook(client):
    test_client, fake = client
    response = test_client.post(
        "/api/v1/webhook",
        json={
            "name": " 测试 Webhook ",
            "description": "备注",
            "url": "https://example.com/hook",
            "events": ["message.created", "message.created"],
        },
    )
    assert response.status_code == 200
    body = response.json()
    assert body["state"] == "success"
    assert body["data"]["secret"] == "whsec_created_secret"
    assert body["data"]["url"] == "https://example.com/hook"
    call = fake.calls[0]
    assert call[0] == "create"
    assert call[1] == "alice"
    assert call[2].name == "测试 Webhook"
    assert call[2].events == ["message.created"]


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"name": " ", "url": "https://example.com/hook", "events": ["a"]},
        {"name": "a", "url": "ftp://example.com/hook", "events": ["a"]},
        {"name": "a", "url": "http://user:pass@example.com/hook", "events": ["a"]},
        {"name": "a", "url": "https://example.com/hook", "events": []},
        {"name": "a", "url": "https://example.com/hook", "events": ["bad event"]},
        {"name": "a", "url": "https://example.com/hook", "events": ["a"], "secret": "short"},
    ],
)
def test_create_webhook_validation_error(client, payload):
    test_client, fake = client
    response = test_client.post("/api/v1/webhook", json=payload)
    assert response.status_code == 422
    assert fake.calls == []


def test_list_and_get_webhook(client):
    test_client, fake = client
    response = test_client.get("/api/v1/webhook")
    assert response.status_code == 200
    assert "secret" not in response.json()["data"][0]
    assert fake.calls[0] == ("list", "alice")

    response = test_client.get("/api/v1/webhook/12")
    assert response.status_code == 200
    assert response.json()["data"]["id"] == 12
    assert "secret" not in response.json()["data"]
    assert fake.calls[1] == ("get", "alice", 12)


def test_update_webhook(client):
    test_client, fake = client
    response = test_client.patch(
        "/api/v1/webhook/12",
        json={"description": None, "is_active": False},
    )
    assert response.status_code == 200
    assert response.json()["data"]["is_active"] is False
    call = fake.calls[0]
    assert call[:3] == ("update", "alice", 12)
    assert call[3].model_fields_set == {"description", "is_active"}
    assert call[3].description is None


@pytest.mark.parametrize(
    "payload",
    [{}, {"name": None}, {"url": None}, {"events": None}, {"events": []}, {"name": " "}],
)
def test_update_webhook_validation_error(client, payload):
    test_client, fake = client
    response = test_client.patch("/api/v1/webhook/12", json=payload)
    assert response.status_code == 422
    assert fake.calls == []


def test_delete_webhook(client):
    test_client, fake = client
    response = test_client.delete("/api/v1/webhook/12")
    assert response.status_code == 200
    assert response.json()["data"] == {"status": True}
    assert fake.calls[0] == ("delete", "alice", 12)


def test_rotate_webhook_secret(client):
    test_client, fake = client
    response = test_client.post("/api/v1/webhook/12/secret/rotate")
    assert response.status_code == 200
    assert response.json()["data"] == {"webhook_id": 12, "secret": "whsec_rotated_secret"}
    assert fake.calls[0] == ("rotate", "alice", 12)


def test_list_webhook_deliveries(client):
    test_client, fake = client
    response = test_client.get("/api/v1/webhook/12/deliveries?limit=10")
    assert response.status_code == 200
    assert response.json()["data"][0]["event"] == "message.created"
    assert fake.calls[0] == ("deliveries", "alice", 12, 10)

    response = test_client.get("/api/v1/webhook/12/deliveries?limit=0")
    assert response.status_code == 422


def test_test_webhook_endpoint(client):
    test_client, fake = client
    response = test_client.post("/api/v1/webhook/12/test")
    assert response.status_code == 200
    body = response.json()["data"]
    assert body["status"] is True
    assert body["delivery"]["event"] == "webhook.test"
    assert fake.calls[0] == ("test", "alice", 12)


class _FakeJwtService:
    def __init__(self, account):
        self.account = account

    def verify_token_service(self, token):
        if token != "good-token":
            return ApiResponse.error("Token.Verify.ErrorAccount", "Token 验证失败", code=401)
        return ApiResponse.success(
            "Token 验证成功",
            {"status": True, "account": self.account, "outTime": 900},
        )


def test_default_management_requires_admin(monkeypatch, fake_service):
    app = FastAPI()
    app.include_router(webhook_api.router)
    test_client = TestClient(app)

    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService("alice"))
    response = test_client.get("/api/v1/webhook", headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 403
    assert response.json()["detail"]["code"] == "API.Access.Denied"
    assert fake_service.calls == []

    monkeypatch.setattr(apikey_api, "jwt_service", _FakeJwtService("admin"))
    response = test_client.get("/api/v1/webhook", headers={"Authorization": "Bearer good-token"})
    assert response.status_code == 200
    assert fake_service.calls[0] == ("list", "admin")


def test_custom_owner_dependency(monkeypatch):
    fake = _FakeWebhookService()
    monkeypatch.setattr(webhook_api, "webhook_service", fake)
    app = FastAPI()
    app.include_router(webhook_api.create_webhook_router(owner_dependency=lambda: "custom-owner"))
    test_client = TestClient(app)

    response = test_client.get("/api/v1/webhook")
    assert response.status_code == 200
    assert fake.calls[0] == ("list", "custom-owner")
