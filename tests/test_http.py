import httpx

from fcw_py_lib.http import Requested


def test_parse_response_success():
    response = httpx.Response(200, json={"ok": True})
    assert Requested._parse_response(response) == {"ok": True}


def test_parse_response_error_message():
    response = httpx.Response(400, json={"message": "bad request"})
    assert Requested._parse_response(response) == {
        "status_code": 400,
        "message": "bad request",
    }


def test_form_error():
    response = httpx.Response(
        401,
        json={"error": "invalid_grant", "error_description": "bad code"},
    )
    assert Requested._form_error(response) == {
        "status_code": 401,
        "error": "invalid_grant",
        "message": "bad code",
    }
