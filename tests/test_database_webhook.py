import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBWebhook, DBWebhookDelivery


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def _create_webhook(dao: DBWebhook, db, **overrides):
    data = {
        "name": "默认 Webhook",
        "description": "测试",
        "owner_id": "alice",
        "url": "https://example.com/hook",
        "secret": "whsec_test_secret",
        "events": ["message.created"],
        "is_active": True,
        "created_at": 1000,
    }
    data.update(overrides)
    return dao.create_webhook_sql(db, **data)


def test_webhook_create_and_query_hides_secret(db):
    dao = DBWebhook()
    created = _create_webhook(dao, db)
    assert created["code"] == 200
    assert created["data"]["name"] == "默认 Webhook"
    assert created["data"]["events"] == ["message.created"]
    assert "secret" not in created["data"]
    assert created["data"]["created_at"] == 1000
    assert created["data"]["updated_at"] == 1000

    result = dao.query_webhook_sql(db, webhook_id=created["data"]["id"], owner_id="alice")
    assert result["code"] == 200
    assert "secret" not in result["data"]

    with_secret = dao.query_webhook_sql(
        db,
        webhook_id=created["data"]["id"],
        owner_id="alice",
        include_secret=True,
    )
    assert with_secret["data"]["secret"] == "whsec_test_secret"


def test_webhook_query_requires_identifier_and_not_found(db):
    assert DBWebhook().query_webhook_sql(db)["code"] == 400
    assert DBWebhook().query_webhook_sql(db, webhook_id=999)["code"] == 404


def test_webhook_list_and_filters(db):
    dao = DBWebhook()
    _create_webhook(dao, db, owner_id="alice", is_active=True)
    _create_webhook(dao, db, owner_id="alice", is_active=False, name="停用")
    _create_webhook(dao, db, owner_id="bob")

    all_alice = dao.query_webhooks_sql(db, owner_id="alice")
    assert all_alice["code"] == 200
    assert len(all_alice["data"]) == 2
    assert all("secret" not in item for item in all_alice["data"])

    active = dao.query_webhooks_sql(db, owner_id="alice", is_active=True)
    assert len(active["data"]) == 1
    assert active["data"][0]["name"] == "默认 Webhook"

    dispatch_rows = dao.query_webhooks_sql(db, is_active=True, include_secret=True)
    assert len(dispatch_rows["data"]) == 2
    assert all(item["secret"] == "whsec_test_secret" for item in dispatch_rows["data"])


def test_webhook_update_and_owner_isolation(db):
    dao = DBWebhook()
    created = _create_webhook(dao, db)
    webhook_id = created["data"]["id"]

    denied = dao.update_webhook_sql(db, owner_id="bob", webhook_id=webhook_id, updates={"name": "越权"})
    assert denied["code"] == 404

    empty = dao.update_webhook_sql(db, owner_id="alice", webhook_id=webhook_id, updates={"unknown": 1})
    assert empty["code"] == 400

    updated = dao.update_webhook_sql(
        db,
        owner_id="alice",
        webhook_id=webhook_id,
        updates={"name": "新名称", "description": None, "events": ["*"], "is_active": False},
    )
    assert updated["code"] == 200
    assert updated["data"]["name"] == "新名称"
    assert updated["data"]["description"] is None
    assert updated["data"]["events"] == ["*"]
    assert updated["data"]["is_active"] is False
    assert "secret" not in updated["data"]


def test_webhook_delete_removes_deliveries(db):
    webhook_dao = DBWebhook()
    delivery_dao = DBWebhookDelivery()
    created = _create_webhook(webhook_dao, db)
    webhook_id = created["data"]["id"]
    assert delivery_dao.create_delivery_sql(db, webhook_id=webhook_id, event="message.created", payload={"a": 1})[
        "code"
    ] == 200

    assert webhook_dao.delete_webhook_sql(db, owner_id="bob", webhook_id=webhook_id)["code"] == 404
    assert delivery_dao.query_deliveries_sql(db, webhook_id=webhook_id)["data"]
    assert webhook_dao.delete_webhook_sql(db, owner_id="alice", webhook_id=webhook_id)["code"] == 200
    assert webhook_dao.query_webhook_sql(db, webhook_id=webhook_id)["code"] == 404
    assert delivery_dao.query_deliveries_sql(db, webhook_id=webhook_id)["data"] == []


def test_delivery_create_update_and_query(db):
    webhook_dao = DBWebhook()
    delivery_dao = DBWebhookDelivery()
    webhook_id = _create_webhook(webhook_dao, db)["data"]["id"]
    now = int(time.time())

    created = delivery_dao.create_delivery_sql(
        db,
        webhook_id=webhook_id,
        event="message.created",
        payload={"id": 1, "text": "hi"},
        created_at=now,
    )
    assert created["code"] == 200
    delivery_id = created["data"]["id"]
    assert created["data"]["status"] == "pending"
    assert created["data"]["payload"] == {"id": 1, "text": "hi"}

    updated = delivery_dao.update_delivery_sql(
        db,
        delivery_id=delivery_id,
        status="failed",
        attempts=2,
        response_code=500,
        error="HTTP 500",
        completed_at=now + 1,
    )
    assert updated["code"] == 200
    assert updated["data"]["status"] == "failed"
    assert updated["data"]["attempts"] == 2
    assert updated["data"]["response_code"] == 500
    assert updated["data"]["completed_at"] == now + 1

    assert delivery_dao.update_delivery_sql(db, delivery_id=999, status="failed", attempts=1)["code"] == 404

    for index in range(3):
        delivery_dao.create_delivery_sql(
            db,
            webhook_id=webhook_id,
            event=f"event.{index}",
            payload=None,
        )
    limited = delivery_dao.query_deliveries_sql(db, webhook_id=webhook_id, limit=2)
    assert limited["code"] == 200
    assert len(limited["data"]) == 2
    assert limited["data"][0]["event"] == "event.2"
    assert delivery_dao.query_deliveries_sql(db, webhook_id=webhook_id, limit=0)["data"][0]["event"] == "event.2"
