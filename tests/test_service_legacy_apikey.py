import time

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBLegacyApiKey
from fcw_py_lib.database.legacy_apikey import hash_api_key
from fcw_py_lib.service import apikey as apikey_module
from fcw_py_lib.service.apikey import LegacyApiKeyService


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


def test_create_list_verify_and_rotate_legacy_key(service_db):
    service = LegacyApiKeyService()
    created = service.create_api_key_service("alice", name="默认")
    assert created.state == "success"
    assert created.code == 0
    data = created.data
    assert data["api_key"].startswith("fcw-ak-")
    assert data["key_prefix"] == data["api_key"][:12]
    assert data["account"] == "alice"
    assert data["notice"]
    key_id = data["id"]

    listed = service.list_api_keys_service("alice")
    assert listed.data["total"] == 1
    item = listed.data["items"][0]
    assert item["id"] == key_id
    assert "api_key" not in item
    assert "notice" not in item
    assert service.list_api_keys_service("bob").data == {"total": 0, "items": []}

    verified = service.verify_api_key_service(data["api_key"])
    assert verified["id"] == key_id
    assert verified["account"] == "alice"

    rotated = service.rotate_api_key_service(key_id, "alice")
    assert rotated.data["api_key"].startswith("fcw-ak-")
    assert rotated.data["api_key"] != data["api_key"]
    assert rotated.data["rotated_at"] is not None
    with pytest.raises(HTTPException) as exc:
        service.verify_api_key_service(data["api_key"])
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "APIKey.Verify.Failure"
    assert service.verify_api_key_service(rotated.data["api_key"])["account"] == "alice"

    revoked = service.revoke_api_key_service(key_id, "alice")
    assert revoked.data["is_revoked"] is True
    with pytest.raises(HTTPException) as exc:
        service.verify_api_key_service(rotated.data["api_key"])
    assert _detail(exc)["code"] == "APIKey.Verify.Failure"


def test_verify_missing_expired_and_wrong_owner(service_db, monkeypatch):
    service = LegacyApiKeyService()
    with pytest.raises(HTTPException) as exc:
        service.verify_api_key_service("")
    assert _detail(exc)["code"] == "APIKey.Verify.Missing"

    created = service.create_api_key_service("alice", expired_at=int(time.time()) + 10)
    key = created.data["api_key"]
    clock = [time.time() + 20]
    monkeypatch.setattr(apikey_module.time, "time", lambda: clock[0])
    with pytest.raises(HTTPException) as exc:
        service.verify_api_key_service(key)
    assert _detail(exc)["code"] == "APIKey.Verify.Expired"

    with pytest.raises(HTTPException) as exc:
        service.rotate_api_key_service(created.data["id"], "alice")
    assert exc.value.status_code == 400
    assert _detail(exc)["code"] == "APIKey.Rotate.Expired"

    with pytest.raises(HTTPException) as exc:
        service.revoke_api_key_service(created.data["id"], "bob")
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "APIKey.Revoke.NotFound"

    with pytest.raises(HTTPException) as exc:
        service.rotate_api_key_service(created.data["id"], "bob")
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "APIKey.Rotate.NotFound"


def test_create_rejects_expired_at_and_hash_is_sha256(service_db):
    service = LegacyApiKeyService()
    with pytest.raises(HTTPException) as exc:
        service.create_api_key_service("alice", expired_at=int(time.time()) - 1)
    assert exc.value.status_code == 400
    assert _detail(exc)["code"] == "APIKey.Create.ExpiredAt.Invalid"

    created = service.create_api_key_service("alice")
    raw = created.data["api_key"]
    assert DBLegacyApiKey().query_api_key_by_hash_sql(service_db, api_key=raw)["code"] == 200
    assert hash_api_key(raw) != raw


def test_custom_key_generator(service_db):
    service = LegacyApiKeyService(
        key_generator=lambda: "fcw-ak-custom-generated-key-value"
    )
    created = service.create_api_key_service("alice")
    assert created.data["api_key"] == "fcw-ak-custom-generated-key-value"
    assert created.data["key_prefix"] == "fcw-ak-custo"

    invalid = LegacyApiKeyService(key_generator=lambda: "bad-prefix-key")
    with pytest.raises(HTTPException) as exc:
        invalid.create_api_key_service("alice")
    assert exc.value.status_code == 500
    assert _detail(exc)["code"] == "Internal Server Error"
