import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBLegacyApiKey, LegacyApiKeyModel
from fcw_py_lib.database.legacy_apikey import (
    API_KEY_HASH_LENGTH,
    API_KEY_PREFIX,
    api_key_display_prefix,
    generate_api_key,
    hash_api_key,
)


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def _create(dao: DBLegacyApiKey, db, account: str = "alice", api_key: str | None = None):
    key = api_key or generate_api_key()
    return dao.create_api_key_sql(db, LegacyApiKeyModel(account=account, name="默认 Key"), key), key


def test_sha256_digest_matches_known_vectors_and_hashlib():
    import hashlib

    from fcw_py_lib.database.legacy_apikey import _sha256_digest

    for raw in [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64, b"a" * 1000]:
        assert _sha256_digest(raw) == hashlib.sha256(raw).hexdigest()


def test_generate_and_hash_legacy_api_key():
    first = generate_api_key()
    second = generate_api_key()

    assert first.startswith(API_KEY_PREFIX)
    assert first != second
    assert api_key_display_prefix(first) == first[:12]
    assert hash_api_key(first) == hash_api_key(first)
    assert len(hash_api_key(first)) == API_KEY_HASH_LENGTH
    assert first not in hash_api_key(first)


def test_legacy_apikey_create_query_hash_and_id(db):
    dao = DBLegacyApiKey()
    created, key = _create(dao, db)
    assert created["code"] == 200
    row = created["data"]
    assert row["account"] == "alice"
    assert row["key_prefix"] == key[:12]
    assert "key_hash" not in row

    by_hash = dao.query_api_key_by_hash_sql(db, api_key=key, is_revoked=False)
    assert by_hash["code"] == 200
    assert by_hash["data"]["id"] == row["id"]

    by_id = dao.query_api_key_by_id_sql(db, key_id=row["id"], account="alice")
    assert by_id["code"] == 200
    assert dao.query_api_key_by_id_sql(db, key_id=row["id"], account="bob")["code"] == 404
    assert dao.query_api_key_by_hash_sql(db, api_key="unknown")["code"] == 404


def test_legacy_apikey_list_revoke_and_rotate(db):
    dao = DBLegacyApiKey()
    created, key = _create(dao, db)
    key_id = created["data"]["id"]
    _create(dao, db, account="bob")

    listed = dao.list_api_keys_sql(db, account="alice")
    assert listed["code"] == 200
    assert len(listed["data"]) == 1
    assert listed["data"][0]["id"] == key_id

    assert dao.revoke_api_key_sql(db, key_id=key_id, account="bob")["code"] == 404
    rotated, new_key = _create(dao, db, account="bob")[0], None
    assert rotated["code"] == 200
    rotated_key_id = rotated["data"]["id"]
    new_key = generate_api_key()
    result = dao.rotate_api_key_sql(db, key_id=rotated_key_id, account="bob", new_api_key=new_key)
    assert result["code"] == 200
    assert result["data"]["key_prefix"] == new_key[:12]
    assert result["data"]["rotated_at"] is not None
    assert dao.query_api_key_by_hash_sql(db, api_key=new_key)["code"] == 200
    assert dao.rotate_api_key_sql(db, key_id=999, account="bob", new_api_key=new_key)["code"] == 404

    revoked = dao.revoke_api_key_sql(db, key_id=key_id, account="alice")
    assert revoked["code"] == 200
    assert revoked["data"]["is_revoked"] is True
    assert revoked["data"]["revoked_at"] is not None
    assert dao.revoke_api_key_sql(db, key_id=key_id, account="alice")["code"] == 404

    original_key = key
    assert dao.query_api_key_by_hash_sql(db, api_key=original_key, is_revoked=False)["code"] == 404


def test_legacy_apikey_touch_last_used(db):
    dao = DBLegacyApiKey()
    created, _ = _create(dao, db)
    key_id = created["data"]["id"]
    assert created["data"]["last_used_at"] is None

    assert dao.touch_api_key_sql(db, key_id=key_id)["code"] == 200
    row = dao.query_api_key_by_id_sql(db, key_id=key_id)["data"]
    assert row["last_used_at"] is not None
    assert dao.touch_api_key_sql(db, key_id=999)["code"] == 404


def test_legacy_apikey_expired_at_roundtrip(db):
    dao = DBLegacyApiKey()
    key = generate_api_key()
    future = int(time.time()) + 3600
    created = dao.create_api_key_sql(
        db,
        LegacyApiKeyModel(account="alice", name="临时", expired_at=future),
        key,
    )
    assert created["data"]["expired_at"] == future
