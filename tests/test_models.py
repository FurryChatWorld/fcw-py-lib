import pytest
from fastapi import HTTPException
from pydantic import BaseModel

from fcw_py_lib import models as models_module
from fcw_py_lib.models import AccessModel, ApiErrorResponse, Envelope, SsoTokenData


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


def test_models_package_reexports_submodules():
    from fcw_py_lib.models import apikey as apikey_models
    from fcw_py_lib.models import common as common_models
    from fcw_py_lib.models import docs as docs_models
    from fcw_py_lib.models import sso as sso_models
    from fcw_py_lib.models import webhook as webhook_models

    assert apikey_models.ApiKeyCreateModel is models_module.ApiKeyCreateModel
    assert common_models.Envelope is models_module.Envelope
    assert sso_models.AccessModel is models_module.AccessModel
    assert webhook_models.WebhookCreateModel is models_module.WebhookCreateModel
    assert docs_models.WebhookDeliveryData is models_module.WebhookDeliveryData
    assert all(hasattr(models_module, name) for name in models_module.__all__)


def test_all_model_fields_have_description():
    """所有公开模型的字段都必须有 description，否则接入方的 OpenAPI 文档会缺字段说明。"""
    missing = [
        f"{name}.{field_name}"
        for name, model in vars(models_module).items()
        if isinstance(model, type)
        and model is not BaseModel
        and issubclass(model, BaseModel)
        for field_name, field_info in model.model_fields.items()
        if not field_info.description
    ]
    assert missing == []
