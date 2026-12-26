import time

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from fcw_py_lib.database import Base, DBAccess, DBOIDCState, config as db_config
from fcw_py_lib.models import AccessModel


@pytest.fixture
def db():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        yield session


def _access_model(**overrides) -> AccessModel:
    data = {
        "access_token": "a" * 64,
        "refresh_token": "b" * 64,
        "account": "alice",
        "expired": int(time.time()) + 900,
    }
    data.update(overrides)
    return AccessModel(**data)


def test_access_create_and_query(db):
    access = DBAccess()
    assert access.create_access_sql(db, _access_model())["code"] == 200

    result = access.query_access_sql(db, access_token="a" * 64, is_revoked=None)
    assert result["code"] == 200
    assert result["data"]["account"] == "alice"
    assert result["data"]["is_revoked"] is False


def test_access_query_requires_parameter(db):
    assert DBAccess().query_access_sql(db)["code"] == 400


def test_access_query_not_found(db):
    assert DBAccess().query_access_sql(db, access_token="missing")["code"] == 404


def test_access_revoke(db):
    access = DBAccess()
    access.create_access_sql(db, _access_model())

    assert access.revoke_access_sql(db, refresh_token="b" * 64)["code"] == 200

    active = access.query_access_sql(db, refresh_token="b" * 64, is_revoked=False)
    assert active["code"] == 404

    any_state = access.query_access_sql(db, refresh_token="b" * 64, is_revoked=None)
    assert any_state["code"] == 200
    assert any_state["data"]["is_revoked"] is True


def test_access_revoke_not_found(db):
    assert DBAccess().revoke_access_sql(db, refresh_token="missing")["code"] == 404


def test_access_duplicate_token_returns_error(db):
    access = DBAccess()
    assert access.create_access_sql(db, _access_model())["code"] == 200
    assert access.create_access_sql(db, _access_model())["code"] == 500


def test_oidc_state_lifecycle(db):
    state = DBOIDCState()
    assert state.create_state_sql(db, state="s" * 12, nonce="n" * 32, code_verifier="v" * 43)["code"] == 200

    queried = state.query_state_sql(db, "s" * 12)
    assert queried["code"] == 200
    assert queried["data"]["nonce"] == "n" * 32
    assert queried["data"]["code_verifier"] == "v" * 43

    assert state.delete_state_sql(db, "s" * 12)["code"] == 200
    assert state.query_state_sql(db, "s" * 12)["code"] == 404


def test_oidc_delete_state_not_found(db):
    assert DBOIDCState().delete_state_sql(db, "missing")["code"] == 404


def test_oidc_cleanup_expired(db):
    state = DBOIDCState()
    state.create_state_sql(db, state="a" * 12, nonce="n" * 32, code_verifier="v" * 43)

    result = state.delete_expired_state_sql(db, int(time.time()) + 10)
    assert result["code"] == 200
    assert state.query_state_sql(db, "a" * 12)["code"] == 404


def test_access_and_oidc_queries_use_writer(monkeypatch, db):
    calls = []

    class _FakeBindGroup:
        def set(self, value):
            calls.append(("set", value))
            return "token"

        def reset(self, token):
            calls.append(("reset", token))

    monkeypatch.setattr(db_config, "bind_group_var", _FakeBindGroup())

    assert DBAccess().query_access_sql(db)["code"] == 400
    assert DBOIDCState().query_state_sql(db, "missing")["code"] == 404
    assert calls == [
        ("set", "default"),
        ("reset", "token"),
        ("set", "default"),
        ("reset", "token"),
    ]
