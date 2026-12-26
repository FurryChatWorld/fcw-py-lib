import pytest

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


def test_parse_response_error_detail_message():
    response = httpx.Response(
        401,
        json={"detail": {"code": "Token.Verify.Failure", "message": "访问令牌无效"}},
    )
    assert Requested._parse_response(response) == {
        "status_code": 401,
        "message": "访问令牌无效",
    }


def test_parse_response_error_detail_string():
    response = httpx.Response(404, json={"detail": "Not Found"})
    assert Requested._parse_response(response) == {
        "status_code": 404,
        "message": "Not Found",
    }


class _FakeClient:
    """记录调用参数并返回预设响应的 httpx.Client 替身。"""

    def __init__(self, response: httpx.Response):
        self.response = response
        self.calls: list[dict] = []

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        return False

    def post(self, url: str, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.response


def _install_fake_client(monkeypatch, response: httpx.Response) -> _FakeClient:
    fake = _FakeClient(response)
    monkeypatch.setattr(httpx, "Client", lambda **kwargs: fake)
    return fake


def test_post_json_sync_success(monkeypatch):
    fake = _install_fake_client(monkeypatch, httpx.Response(200, json={"ok": True}))

    result = Requested.post_json_sync(
        "https://example.com/api/v1/cos/presign",
        json={"application": "FCW-Test"},
        headers={"X-Trace-Id": "trace"},
        timeout=3.0,
    )

    assert result == {"ok": True}
    assert fake.calls == [
        {
            "url": "https://example.com/api/v1/cos/presign",
            "json": {"application": "FCW-Test"},
            "headers": {"X-Trace-Id": "trace"},
            "timeout": 3.0,
        }
    ]


def test_post_json_sync_error_returns_structured_message(monkeypatch):
    _install_fake_client(
        monkeypatch,
        httpx.Response(
            401,
            json={"detail": {"code": "Token.Verify.Failure", "message": "访问令牌无效"}},
        ),
    )

    result = Requested.post_json_sync("https://example.com/api/v1/cos/presign", json={})

    assert result == {"status_code": 401, "message": "访问令牌无效"}


def test_post_json_sync_error_without_json_body(monkeypatch):
    _install_fake_client(monkeypatch, httpx.Response(502, text="bad gateway"))

    result = Requested.post_json_sync("https://example.com/api/v1/cos/presign", json={})

    assert result == {"status_code": 502, "message": "bad gateway"}


class _FakeAsyncClient:
    """记录调用参数并返回预设响应的 httpx.AsyncClient 替身。"""

    def __init__(self, response: httpx.Response):
        self.response = response
        self.calls: list[dict] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def post(self, url: str, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.response


async def test_post_return_response_and_default_parsing(monkeypatch):
    raw = httpx.Response(400, text="bad request")
    fake = _FakeAsyncClient(raw)
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kwargs: fake)

    response = await Requested.post(
        "https://example.com/hook",
        data="raw-body",
        headers={"Content-Type": "application/json"},
        return_response=True,
    )
    assert response is raw
    assert fake.calls[0]["data"] == "raw-body"

    fake.response = httpx.Response(200, json={"ok": True})
    parsed = await Requested.post("https://example.com/hook", json={"a": 1})
    assert parsed == {"ok": True}


class _RecordingAsyncClient(_FakeAsyncClient):
    """额外记录 AsyncClient 构造参数。"""

    def __init__(self, response: httpx.Response):
        super().__init__(response)
        self.client_kwargs: dict = {}

    def set_client_kwargs(self, kwargs: dict):
        self.client_kwargs = kwargs


async def test_post_content_and_transport(monkeypatch):
    raw = httpx.Response(200, json={"ok": True})
    fake = _RecordingAsyncClient(raw)

    def fake_async_client(**kwargs):
        fake.set_client_kwargs(kwargs)
        return fake

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)
    transport = httpx.MockTransport(lambda request: raw)

    result = await Requested.post(
        "https://example.com/hook",
        content=b"raw-body",
        transport=transport,
        headers={"X-Signature": "sig"},
        return_response=True,
    )

    assert result is raw
    assert fake.client_kwargs["transport"] is transport
    assert "verify" not in fake.client_kwargs
    assert "proxy" not in fake.client_kwargs
    assert fake.calls[0]["content"] == b"raw-body"
    assert fake.calls[0]["headers"] == {"X-Signature": "sig"}


async def test_post_defaults_to_verify_and_proxy(monkeypatch):
    raw = httpx.Response(200, json={"ok": True})
    fake = _RecordingAsyncClient(raw)

    def fake_async_client(**kwargs):
        fake.set_client_kwargs(kwargs)
        return fake

    monkeypatch.setattr(httpx, "AsyncClient", fake_async_client)
    await Requested.post("https://example.com/hook", json={"a": 1}, verify=False, proxy="http://proxy")

    assert fake.client_kwargs["verify"] is False
    assert fake.client_kwargs["proxy"] == "http://proxy"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"content": b"raw", "json": {"a": 1}},
        {"content": b"raw", "data": {"a": 1}},
    ],
)
async def test_post_content_conflicts_with_json_or_data(kwargs):
    with pytest.raises(ValueError, match="`content` can not be used"):
        await Requested.post("https://example.com/hook", **kwargs)
