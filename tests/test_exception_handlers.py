import json

from fastapi.exceptions import RequestValidationError

from fcw_py_lib.exception_handlers import (
    create_validation_exception_handler,
    sanitized_validation_exception_handler,
    validation_exception_handler,
)

_SECRET = "SECRET-TOKEN-VALUE-" * 300


def _response_json(response) -> dict:
    return json.loads(response.body)


async def test_default_validation_handler_keeps_input_and_ctx():
    error = {
        "loc": ("body", "token"),
        "msg": "String should have at most 10 characters",
        "type": "string_too_long",
        "input": _SECRET,
        "ctx": {"max_length": 10},
    }
    response = await validation_exception_handler(None, RequestValidationError([error]))

    assert response.status_code == 422
    detail = _response_json(response)["detail"]
    assert detail[0]["input"] == _SECRET
    assert detail[0]["ctx"] == {"max_length": 10}


async def test_default_validation_handler_serializes_bytes_and_exception_ctx():
    error = {
        "loc": ("body", "payload"),
        "msg": "Invalid input",
        "type": "value_error",
        "input": b"\x01\x02",
        "ctx": {"error": ValueError("bad value")},
    }
    response = await validation_exception_handler(None, RequestValidationError([error]))

    detail = _response_json(response)["detail"][0]
    assert detail["input"] == "0102"
    assert detail["ctx"] == {"error": "bad value"}


async def test_sanitized_validation_handler_only_returns_loc_msg_type():
    errors = [
        {
            "loc": ("body", "client_access_token"),
            "msg": "String should have at most 4096 characters",
            "type": "string_too_long",
            "input": _SECRET,
            "ctx": {"max_length": 4096},
        },
        {
            "loc": ("body", "account"),
            "msg": "Field required",
            "type": "missing",
            "input": {"token": _SECRET},
        },
    ]
    response = await sanitized_validation_exception_handler(None, RequestValidationError(errors))

    assert response.status_code == 422
    detail = _response_json(response)["detail"]
    assert detail == [
        {
            "loc": ["body", "client_access_token"],
            "msg": "String should have at most 4096 characters",
            "type": "string_too_long",
        },
        {
            "loc": ["body", "account"],
            "msg": "Field required",
            "type": "missing",
        },
    ]
    assert "SECRET-TOKEN-VALUE" not in response.body.decode()


async def test_create_validation_exception_handler_sanitize_flag():
    handler = create_validation_exception_handler(sanitize=True)
    error = {
        "loc": ("body", "secret"),
        "msg": "bad",
        "type": "value_error",
        "input": _SECRET,
    }
    response = await handler(None, RequestValidationError([error]))
    assert _response_json(response)["detail"] == [
        {"loc": ["body", "secret"], "msg": "bad", "type": "value_error"}
    ]
    assert "SECRET-TOKEN-VALUE" not in response.body.decode()
