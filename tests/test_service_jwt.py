import time

import pytest
from fastapi import HTTPException

from fcw_py_lib.service import jwt as jwt_module
from fcw_py_lib.service.jwt import JWTService


class _FakeDBAccess:
    def __init__(self, result):
        self._result = result

    def query_access_sql(self, db, **kwargs):
        return self._result


@pytest.fixture
def patch_db(monkeypatch):
    def _apply(result):
        monkeypatch.setattr(jwt_module, "DBAccess", lambda: _FakeDBAccess(result))
        monkeypatch.setattr(jwt_module, "get_session", lambda: object())

    return _apply


def _detail(exc: HTTPException) -> dict:
    return exc.value.detail


def test_verify_token_without_credentials(patch_db):
    patch_db({"code": 404})
    with pytest.raises(HTTPException) as exc:
        JWTService().verify_token_service("")
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "Token.Verify.ErrorAccount"
    assert _detail(exc)["data"] == {"status": False}


def test_verify_token_not_found(patch_db):
    patch_db({"code": 404})
    with pytest.raises(HTTPException) as exc:
        JWTService().verify_token_service("token")
    assert exc.value.status_code == 404
    assert _detail(exc)["code"] == "Token.Verify.NotFound"


def test_verify_token_backend_error(patch_db):
    patch_db({"code": 500})
    with pytest.raises(HTTPException) as exc:
        JWTService().verify_token_service("token")
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "Token.Verify.ErrorAccount"


def test_verify_token_revoked(patch_db):
    patch_db(
        {
            "code": 200,
            "data": {
                "account": "alice",
                "expired": int(time.time()) + 900,
                "is_revoked": True,
            },
        }
    )
    with pytest.raises(HTTPException) as exc:
        JWTService().verify_token_service("token")
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "Token.Revoked"


@pytest.mark.parametrize("expired", [None, int(time.time()) - 1])
def test_verify_token_expired(patch_db, expired):
    patch_db(
        {
            "code": 200,
            "data": {"account": "alice", "expired": expired, "is_revoked": False},
        }
    )
    with pytest.raises(HTTPException) as exc:
        JWTService().verify_token_service("token")
    assert exc.value.status_code == 401
    assert _detail(exc)["code"] == "Token.Expired"


def test_verify_token_valid(patch_db):
    expired = int(time.time()) + 900
    patch_db(
        {
            "code": 200,
            "data": {"account": "alice", "expired": expired, "is_revoked": False},
        }
    )
    result = JWTService().verify_token_service("token")
    assert result.state == "success"
    assert result.data["status"] is True
    assert result.data["account"] == "alice"
    assert 0 < result.data["outTime"] <= 900
