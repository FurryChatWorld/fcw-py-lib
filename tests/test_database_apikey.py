import hashlib
import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBApiKey


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def _create(dao: DBApiKey, db, **overrides):
    data = {
        "name": "默认 Key",
        "description": "测试",
        "owner_id": "alice",
        "key_prefix": "fcw-test-ak",
        "scopes": ["read", "write"],
        "expires_at": None,
        "created_at": int(time.time()),
    }
    data.update(overrides)
    if "key_hash" not in data:
        data["key_hash"] = hashlib.sha256(data["key_prefix"].encode()).hexdigest()
    return dao.create_api_key_sql(db, **data)


def test_apikey_create_and_query(db):
    dao = DBApiKey()
    created = _create(dao, db)
    assert created["code"] == 200
    assert created["data"]["owner_id"] == "alice"
    assert created["data"]["scopes"] == ["read", "write"]
    assert "key_hash" not in created["data"]

    key_hash = hashlib.sha256(b"fcw-test-ak").hexdigest()
    result = dao.query_api_key_sql(db, key_hash=key_hash, owner_id="alice")
    assert result["code"] == 200
    data = result["data"]
    assert data["name"] == "默认 Key"
    assert data["scopes"] == ["read", "write"]
    assert data["is_active"] is True
    assert data["is_revoked"] is False
    assert data["key_hash"] == key_hash


def test_apikey_query_requires_identifier(db):
    assert DBApiKey().query_api_key_sql(db)["code"] == 400


def test_apikey_query_not_found(db):
    assert DBApiKey().query_api_key_sql(db, key_id=999)["code"] == 404


def test_apikey_duplicate_hash_returns_error(db):
    dao = DBApiKey()
    assert _create(dao, db, key_hash="a" * 64)["code"] == 200
    assert _create(dao, db, key_hash="a" * 64)["code"] == 500


def test_apikey_same_prefix_allowed_for_multiple_keys(db):
    dao = DBApiKey()
    assert _create(dao, db, key_prefix="fcw-test-ak", key_hash="a" * 64)["code"] == 200
    assert _create(dao, db, key_prefix="fcw-test-ak", key_hash="b" * 64)["code"] == 200
    assert len(dao.query_api_keys_sql(db, owner_id="alice")["data"]) == 2


def test_apikey_list_and_owner_isolation(db):
    dao = DBApiKey()
    _create(dao, db, key_prefix="fcw-message-ak", key_hash="a" * 64, owner_id="alice")
    _create(dao, db, key_prefix="fcw-message-ak", key_hash="b" * 64, owner_id="bob")

    alice_keys = dao.query_api_keys_sql(db, owner_id="alice")
    assert alice_keys["code"] == 200
    assert len(alice_keys["data"]) == 1
    assert alice_keys["data"][0]["key_prefix"] == "fcw-message-ak"
    assert "key_hash" not in alice_keys["data"][0]

    assert dao.query_api_keys_sql(db, owner_id="nobody")["data"] == []


def test_apikey_revoke_and_owner_check(db):
    dao = DBApiKey()
    created = _create(dao, db)
    key_id = created["data"]["id"]

    forbidden = dao.revoke_api_key_sql(db, owner_id="bob", key_id=key_id)
    assert forbidden["code"] == 404

    revoked = dao.revoke_api_key_sql(db, owner_id="alice", key_id=key_id)
    assert revoked["code"] == 200
    assert revoked["data"]["is_revoked"] is True
    assert revoked["data"]["is_active"] is False
    assert revoked["data"]["revoked_at"] is not None


def test_apikey_revoke_not_found(db):
    assert DBApiKey().revoke_api_key_sql(db, owner_id="alice", key_id=999)["code"] == 404


def test_apikey_update_last_used(db):
    dao = DBApiKey()
    key_id = _create(dao, db)["data"]["id"]

    assert dao.update_last_used_at_sql(db, key_id=key_id, last_used_at=123456)["code"] == 200
    assert dao.query_api_key_sql(db, key_id=key_id)["data"]["last_used_at"] == 123456
    assert dao.update_last_used_at_sql(db, key_id=999, last_used_at=123456)["code"] == 404
