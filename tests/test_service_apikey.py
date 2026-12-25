import time

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBApiKey
from fcw_py_lib.models import ApiKeyCreateModel
from fcw_py_lib.service import apikey as apikey_module
from fcw_py_lib.service.apikey import ApiKeyService


@pytest.fixture
def service_db(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    monkeypatch.setattr(apikey_module, "get_session", lambda: session)
    yield session
    session.close()


def _detail(exc: HTTPException) -> dict:
    return exc.value.detail


def _create(service: ApiKeyService, owner: str = "alice", **overrides):
    data = {"name": "测试 Key", "scopes": ["read"]}
    data.update(overrides)
    return service.create_key_service(owner, ApiKeyCreateModel(**data))


def test_create_key_returns_plaintext_once_and_stores_hash(service_db):
    service = ApiKeyService()
    result = _create(service, scopes=["read", "write"], expires_in=3600)

    assert result.state == "success"
    raw_key = result.data["key"]
    assert raw_key.startswith("fcw-test-ak-")
    assert result.data["key_prefix"] == "fcw-test-ak"
    assert raw_key.startswith(result.data["key_prefix"] + "-")
    assert result.data["owner_id"] == "alice"
    assert result.data["scopes"] == ["read", "write"]
    assert result.data["expires_at"] is not None

    record = DBApiKey().query_api_key_sql(service_db, key_id=result.data["id"])
    assert record["code"] == 200
    assert record["data"]["key_hash"] != raw_key
    assert len(record["data"]["key_hash"]) == 64


def test_verify_key_success_and_touch_last_used(service_db):
    service = ApiKeyService()
    created = _create(service, scopes=["read", "write"])
    raw_key = created.data["key"]

    verified = service.verify_key_service(raw_key, required_scopes=["read"])
    assert verified.state == "success"
    assert verified.data["owner_id"] == "alice"
    assert verified.data["key_id"] == created.data["id"]
    assert verified.data["scopes"] == ["read", "write"]

    listed = service.list_keys_service("alice")
    assert listed.data[0]["last_used_at"] is not None
    assert "key_hash" not in listed.data[0]
    assert "key" not in listed.data[0]


@pytest.mark.parametrize(
    "raw_key",
    ["", None, "not-a-key", "fcw-test-ak", "fcw-test-ak-short", "fcw-other-ak-" + "a" * 32],
)
def test_verify_key_invalid_formats(service_db, raw_key):
    service = ApiKeyService()
    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(raw_key)
    assert exc.value.status_code == 401
    expected = "ApiKey.Missing" if not raw_key else "ApiKey.Invalid"
    assert _detail(exc)["code"] == expected


def test_verify_key_wrong_secret_and_unknown_prefix(service_db):
    service = ApiKeyService()
    created = _create(service)
    key_prefix = created.data["key_prefix"]

    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(f"{key_prefix}-{'x' * 32}")
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "ApiKey.Invalid"

    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(f"fcw-other-ak-{'x' * 32}")
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "ApiKey.Invalid"


def test_verify_key_scopes(service_db):
    service = ApiKeyService()
    raw_key = _create(service, scopes=["read", "write"]).data["key"]

    assert service.verify_key_service(raw_key, required_scopes="write").state == "success"

    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(raw_key, required_scopes=["read", "admin"])
    assert exc.value.status_code == 403
    assert _detail(exc)["code"] == "ApiKey.ScopeDenied"
    assert _detail(exc)["data"] == {"missing_scopes": ["admin"]}


def test_verify_key_expired(service_db, monkeypatch):
    clock = [1000.0]
    monkeypatch.setattr(apikey_module.time, "time", lambda: clock[0])
    service = ApiKeyService()
    raw_key = _create(service, expires_in=10).data["key"]

    assert service.verify_key_service(raw_key).state == "success"

    clock[0] = 1011.0
    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(raw_key)
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "ApiKey.Expired"


def test_revoke_key_and_verify_revoked(service_db):
    service = ApiKeyService()
    created = _create(service)
    key_id = created.data["id"]
    raw_key = created.data["key"]

    revoked = service.revoke_key_service("alice", key_id)
    assert revoked.state == "success"
    assert revoked.data == {"status": True}

    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(raw_key)
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "ApiKey.Revoked"

    # 重复撤销保持幂等
    assert service.revoke_key_service("alice", key_id).state == "success"


def test_verify_key_disabled(service_db):
    service = ApiKeyService()
    created = _create(service)
    record = DBApiKey().query_api_key_sql(service_db, key_id=created.data["id"])
    row = service_db.query(DBApiKey).filter(DBApiKey.id == record["data"]["id"]).first()
    row.is_active = False
    service_db.commit()

    with pytest.raises(HTTPException) as exc:
        service.verify_key_service(created.data["key"])
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "ApiKey.Disabled"


def test_key_owner_isolation(service_db):
    service = ApiKeyService()
    created = _create(service, owner="alice")
    key_id = created.data["id"]

    assert service.list_keys_service("bob").data == []

    with pytest.raises(HTTPException) as exc:
        service.get_key_service("bob", key_id)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "ApiKey.NotFound"

    with pytest.raises(HTTPException) as exc:
        service.revoke_key_service("bob", key_id)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "ApiKey.NotFound"

    assert service.get_key_service("alice", key_id).data["id"] == key_id
    assert service.verify_key_service(created.data["key"]).state == "success"


def test_get_and_revoke_not_found(service_db):
    service = ApiKeyService()
    with pytest.raises(HTTPException) as exc:
        service.get_key_service("alice", 999)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "ApiKey.NotFound"

    with pytest.raises(HTTPException) as exc:
        service.revoke_key_service("alice", 999)
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "ApiKey.NotFound"


def test_custom_app_name(service_db):
    service = ApiKeyService(app_name="Message")
    created = _create(service)
    assert created.data["key"].startswith("fcw-message-ak-")
    assert created.data["key_prefix"] == "fcw-message-ak"
    assert service.verify_key_service(created.data["key"]).state == "success"

    normalized = ApiKeyService(app_name="FCW-MSG")
    assert normalized.key_prefix == "fcw-msg-ak"
    assert _create(normalized).data["key"].startswith("fcw-msg-ak-")

    with pytest.raises(HTTPException) as exc:
        ApiKeyService(app_name="other").verify_key_service(created.data["key"])
    assert _detail(exc)["code"] == "ApiKey.Invalid"


def test_default_app_name_from_client_id(service_db):
    service = ApiKeyService()
    assert service.key_prefix == "fcw-test-ak"
    assert _create(service).data["key"].startswith("fcw-test-ak-")


def test_create_key_requires_account(service_db):
    with pytest.raises(HTTPException) as exc:
        _create(ApiKeyService(), owner="")
    assert exc.value.status_code == 400
    assert _detail(exc)["code"] == "ApiKey.Create.Error"
