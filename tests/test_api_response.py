import pytest
from fastapi import HTTPException

from fcw_py_pip.api_response import ApiResponse


def test_success_response():
    response = ApiResponse.success("操作成功", {"id": 1})
    assert response.state == "success"
    assert response.message == "操作成功"
    assert response.code == 0
    assert response.data == {"id": 1}


def test_error_defaults_to_400():
    with pytest.raises(HTTPException) as exc_info:
        ApiResponse.error("API.Access.Denied", "无权访问")

    assert exc_info.value.status_code == 400
    assert exc_info.value.detail == {
        "state": "error",
        "code": "API.Access.Denied",
        "message": "无权访问",
        "data": None,
    }


def test_error_custom_status_code():
    with pytest.raises(HTTPException) as exc_info:
        ApiResponse.error("Token.Verify.NotFound", "Token 未找到", code=404)

    assert exc_info.value.status_code == 404
