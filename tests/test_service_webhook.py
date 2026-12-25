import json

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBWebhook
from fcw_py_lib.models import WebhookCreateModel, WebhookUpdateModel
from fcw_py_lib.service import webhook as webhook_module
from fcw_py_lib.service.webhook import WebhookService, build_webhook_signature, verify_webhook_signature


@pytest.fixture
def service_db(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    monkeypatch.setattr(webhook_module, "get_session", lambda: session)
    yield session
    session.close()


def _detail(exc: HTTPException) -> dict:
    return exc.value.detail


def _create(service: WebhookService, owner: str = "alice", **overrides):
    data = {
        "name": "测试 Webhook",
        "url": "https://example.com/hook",
        "events": ["message.created"],
    }
    data.update(overrides)
    return service.create_webhook_service(owner, WebhookCreateModel(**data))


def _install_post(monkeypatch, responses):
    calls = []

    async def fake_post(url, **kwargs):
        calls.append({"url": url, **kwargs})
        index = min(len(calls) - 1, len(responses) - 1)
        item = responses[index]
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(webhook_module.Requested, "post", fake_post)
    return calls


def test_create_list_get_do_not_expose_secret(service_db):
    service = WebhookService()
    created = _create(service, description="备注", events=["message.created", "message.created"])
    assert created.state == "success"
    assert created.data["secret"].startswith("whsec_")
    assert created.data["events"] == ["message.created"]
    assert created.data["owner_id"] == "alice"

    stored = DBWebhook().query_webhook_sql(service_db, webhook_id=created.data["id"], include_secret=True)
    assert stored["data"]["secret"] == created.data["secret"]

    listed = service.list_webhooks_service("alice")
    assert len(listed.data) == 1
    assert "secret" not in listed.data[0]

    detail = service.get_webhook_service("alice", created.data["id"])
    assert detail.data["id"] == created.data["id"]
    assert "secret" not in detail.data


def test_create_with_custom_secret_and_empty_account(service_db):
    service = WebhookService()
    created = _create(service, secret="my-custom-secret")
    assert created.state == "success"
    assert created.data["secret"] == "my-custom-secret"

    with pytest.raises(HTTPException) as exc:
        _create(service, owner="")
    assert exc.value.status_code == 400
    assert _detail(exc)["code"] == "Webhook.Create.Error"


def test_update_rotate_delete_and_owner_isolation(service_db):
    service = WebhookService()
    alice_hook = _create(service)
    bob_hook = _create(service, owner="bob", url="https://bob.example.com/hook")
    alice_id = alice_hook.data["id"]
    bob_id = bob_hook.data["id"]

    assert service.list_webhooks_service("alice").data[0]["id"] == alice_id
    with pytest.raises(HTTPException) as exc:
        service.get_webhook_service("alice", bob_id)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Webhook.NotFound"

    updated = service.update_webhook_service(
        "alice",
        alice_id,
        WebhookUpdateModel(
            name="新名称",
            url="https://example.org/new",
            events=["message.*"],
            description=None,
            is_active=False,
        ),
    )
    assert updated.state == "success"
    assert updated.data["name"] == "新名称"
    assert updated.data["url"] == "https://example.org/new"
    assert updated.data["events"] == ["message.*"]
    assert updated.data["description"] is None
    assert updated.data["is_active"] is False
    assert "secret" not in updated.data

    with pytest.raises(HTTPException) as exc:
        service.update_webhook_service("alice", bob_id, WebhookUpdateModel(name="越权"))
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Webhook.NotFound"

    rotated = service.rotate_secret_service("alice", alice_id)
    assert rotated.state == "success"
    assert rotated.data["webhook_id"] == alice_id
    assert rotated.data["secret"].startswith("whsec_")
    assert rotated.data["secret"] != alice_hook.data["secret"]
    stored = DBWebhook().query_webhook_sql(service_db, webhook_id=alice_id, include_secret=True)
    assert stored["data"]["secret"] == rotated.data["secret"]

    with pytest.raises(HTTPException) as exc:
        service.rotate_secret_service("alice", bob_id)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Webhook.NotFound"

    with pytest.raises(HTTPException) as exc:
        service.delete_webhook_service("alice", bob_id)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Webhook.NotFound"

    deleted = service.delete_webhook_service("alice", alice_id)
    assert deleted.state == "success"
    assert deleted.data == {"status": True}
    assert service.list_webhooks_service("alice").data == []
    assert service.get_webhook_service("bob", bob_id).data["id"] == bob_id


def test_webhook_signature_build_and_verify():
    signature = build_webhook_signature("secret", 1000, '{"a":1}')
    assert signature.startswith("sha256=")
    assert verify_webhook_signature("secret", '{"a":1}', signature, 1000, tolerance=10, now=1000)
    assert verify_webhook_signature("secret", b'{"a":1}', signature, "1000", tolerance=10, now=1005)

    assert not verify_webhook_signature("secret", '{"a":2}', signature, 1000, tolerance=10, now=1000)
    assert not verify_webhook_signature("other", '{"a":1}', signature, 1000, tolerance=10, now=1000)
    assert not verify_webhook_signature("secret", '{"a":1}', signature, 1000, tolerance=10, now=1020)
    assert not verify_webhook_signature("secret", '{"a":1}', signature, "bad", tolerance=10, now=1000)
    assert not verify_webhook_signature("secret", '{"a":1}', "", 1000, tolerance=10, now=1000)
    assert verify_webhook_signature("secret", '{"a":1}', signature, 1000, tolerance=-1, now=999999)


async def test_dispatch_event_creates_signed_deliveries_and_filters(service_db, monkeypatch):
    service = WebhookService(max_attempts=1, retry_backoff=0)
    exact = _create(service, name="exact", url="https://example.com/exact", events=["message.created"])
    wildcard = _create(service, name="wildcard", url="https://example.com/wildcard", events=["message.*"])
    _create(service, name="inactive", url="https://example.com/inactive", events=["*"], is_active=False)
    _create(service, owner="bob", name="bob", url="https://bob.example.com/hook", events=["*"])
    calls = _install_post(monkeypatch, [httpx.Response(200, json={"ok": True})])

    result = await service.dispatch_event_service("message.created", {"id": 42}, owner_id="alice")
    assert result.state == "success"
    assert result.data["event"] == "message.created"
    assert result.data["total"] == 2
    assert result.data["success"] == 2
    assert result.data["failed"] == 0
    assert len(calls) == 2
    assert {call["url"] for call in calls} == {"https://example.com/exact", "https://example.com/wildcard"}

    secrets = {
        "https://example.com/exact": exact.data["secret"],
        "https://example.com/wildcard": wildcard.data["secret"],
    }
    for call in calls:
        headers = call["headers"]
        body = call["data"]
        parsed = json.loads(body)
        assert parsed["event"] == "message.created"
        assert parsed["data"] == {"id": 42}
        assert parsed["created_at"] == int(headers["X-FCW-Timestamp"])
        assert call["timeout"] == service.timeout
        assert call["return_response"] is True
        assert headers["Content-Type"] == "application/json"
        assert headers["X-FCW-Event"] == "message.created"
        assert headers["X-FCW-Delivery"].isdigit()
        assert verify_webhook_signature(
            secrets[call["url"]],
            body,
            headers["X-FCW-Signature"],
            headers["X-FCW-Timestamp"],
        )

    deliveries = service.list_deliveries_service("alice", exact.data["id"]).data
    assert len(deliveries) == 1
    assert deliveries[0]["status"] == "success"
    assert deliveries[0]["attempts"] == 1
    assert deliveries[0]["response_code"] == 200
    assert deliveries[0]["payload"] == {"id": 42}

    empty = await service.dispatch_event_service("unknown.event", {}, owner_id="alice")
    assert empty.data["total"] == 0
    assert empty.data["deliveries"] == []

    with pytest.raises(HTTPException) as exc:
        await service.dispatch_event_service("bad event", {})
    assert exc.value.status_code == 400
    assert _detail(exc)["code"] == "Webhook.Event.Invalid"

    with pytest.raises(HTTPException) as exc:
        await service.dispatch_event_service("*", {})
    assert exc.value.status_code == 400
    assert _detail(exc)["code"] == "Webhook.Event.Invalid"


async def test_dispatch_without_owner_matches_all_and_owner_filter(service_db, monkeypatch):
    service = WebhookService(max_attempts=1, retry_backoff=0)
    _create(service, owner="alice", url="https://alice.example.com/hook", events=["system.boot"])
    _create(service, owner="bob", url="https://bob.example.com/hook", events=["system.boot"])
    calls = _install_post(monkeypatch, [httpx.Response(204)])

    result = await service.dispatch_event_service("system.boot", {"version": "1"})
    assert result.data["total"] == 2
    assert len(calls) == 2

    calls.clear()
    result = await service.dispatch_event_service("system.boot", {"version": "2"}, owner_id="bob")
    assert result.data["total"] == 1
    assert calls[0]["url"] == "https://bob.example.com/hook"


async def test_delivery_retries_and_failure_records(service_db, monkeypatch):
    service = WebhookService(max_attempts=3, retry_backoff=0)
    created = _create(service, events=["*"])

    calls = _install_post(monkeypatch, [httpx.Response(500), httpx.Response(200)])
    result = await service.dispatch_event_service("event.retry", {"n": 1})
    assert result.data["success"] == 1
    assert len(calls) == 2
    delivery = result.data["deliveries"][0]
    assert delivery["status"] == "success"
    assert delivery["attempts"] == 2
    assert delivery["response_code"] == 200

    _install_post(monkeypatch, [httpx.Response(400, text="bad request")])
    result = await service.dispatch_event_service("event.bad", {"n": 2})
    delivery = result.data["deliveries"][0]
    assert result.data["failed"] == 1
    assert delivery["status"] == "failed"
    assert delivery["attempts"] == 1
    assert delivery["response_code"] == 400
    assert "HTTP 400" in delivery["error"]

    calls = _install_post(monkeypatch, [{"status_code": 504, "message": "Request timed out"}])
    result = await service.dispatch_event_service("event.timeout", {"n": 3})
    delivery = result.data["deliveries"][0]
    assert len(calls) == 3
    assert delivery["status"] == "failed"
    assert delivery["attempts"] == 3
    assert delivery["response_code"] == 504
    assert delivery["error"] == "Request timed out"

    calls = _install_post(monkeypatch, [RuntimeError("network down")])
    result = await service.dispatch_event_service("event.error", {"n": 4})
    delivery = result.data["deliveries"][0]
    assert len(calls) == 3
    assert delivery["status"] == "failed"
    assert delivery["attempts"] == 3
    assert "network down" in delivery["error"]

    deliveries = service.list_deliveries_service("alice", created.data["id"]).data
    assert len(deliveries) == 4


async def test_test_webhook_service_success_and_failure(service_db, monkeypatch):
    service = WebhookService(max_attempts=1, retry_backoff=0)
    created = _create(service)
    calls = _install_post(monkeypatch, [httpx.Response(200)])

    result = await service.test_webhook_service("alice", created.data["id"])
    assert result.state == "success"
    assert result.data["status"] is True
    delivery = result.data["delivery"]
    assert delivery["event"] == "webhook.test"
    assert delivery["status"] == "success"
    assert delivery["payload"]["webhook_id"] == created.data["id"]
    assert len(calls) == 1
    headers = calls[0]["headers"]
    assert verify_webhook_signature(
        created.data["secret"],
        calls[0]["data"],
        headers["X-FCW-Signature"],
        headers["X-FCW-Timestamp"],
    )

    listed = service.list_deliveries_service("alice", created.data["id"])
    assert len(listed.data) == 1

    _install_post(monkeypatch, [httpx.Response(500)])
    failed = await service.test_webhook_service("alice", created.data["id"])
    assert failed.state == "success"
    assert failed.data["status"] is False
    assert failed.data["delivery"]["status"] == "failed"
    assert failed.data["delivery"]["response_code"] == 500

    with pytest.raises(HTTPException) as exc:
        await service.test_webhook_service("bob", created.data["id"])
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Webhook.NotFound"
    with pytest.raises(HTTPException) as exc:
        service.list_deliveries_service("bob", created.data["id"])
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Webhook.NotFound"
