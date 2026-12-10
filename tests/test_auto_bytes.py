from starlette.requests import Request

from fcw_py_pip.api_response import ApiResponse
from fcw_py_pip.auto_bytes import auto_bytes_response, walk_bytes


def _request(accept: str) -> Request:
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/",
            "headers": [(b"accept", accept.encode())],
        }
    )


def test_walk_bytes_hex():
    result = walk_bytes({"data": b"\x01\x02", "nested": [b"\x03"]}, as_msgpack=False)
    assert result == {"data": "0102", "nested": ["03"]}


def test_walk_bytes_msgpack():
    result = walk_bytes({"data": b"\x01\x02"}, as_msgpack=True)
    assert result == {"data": {"__bytes__": "AQI="}}


async def test_auto_bytes_response_hex():
    @auto_bytes_response
    async def handler(request):
        return ApiResponse.success("ok", {"data": b"\x01"})

    result = await handler(request=_request("application/json"))
    assert result.data == {"data": "01"}


async def test_auto_bytes_response_msgpack():
    @auto_bytes_response
    async def handler(request):
        return ApiResponse.success("ok", {"data": b"\x01"})

    result = await handler(request=_request("application/vnd.msgpack"))
    assert result.data == {"data": {"__bytes__": "AQ=="}}
