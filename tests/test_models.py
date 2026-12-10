import pytest
from fastapi import HTTPException

from fcw_py_pip.models import AccessModel, ApiErrorResponse, Envelope, SsoTokenData


def test_access_model_accepts_expired_none():
    model = AccessModel(
        access_token="a" * 64,
        refresh_token="b" * 64,
        account="user",
        expired=None,
    )
    assert model.expired is None


def test_envelope_generic():
    response = Envelope[dict](
        state="success",
        message="ok",
        code=0,
        data={"id": 1},
    )
    assert response.data == {"id": 1}


def test_error_response():
    response = ApiErrorResponse(
        detail={
            "state": "error",
            "code": "API.Access.Denied",
            "message": "无权访问",
            "data": {"trace_id": "abc"},
        }
    )
    assert response.detail.code == "API.Access.Denied"


def test_sso_token_data_allows_extra():
    data = SsoTokenData(access_token="token", expires_in=900, custom="value")
    assert data.access_token == "token"
    assert data.model_extra["custom"] == "value"


def test_access_model_rejects_invalid_token_length():
    with pytest.raises(Exception):
        AccessModel(access_token="short", refresh_token="b" * 64, account="user")
