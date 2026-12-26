import json

import httpx
import pytest

from fcw_py_lib import webhook_guard
from fcw_py_lib.service import webhook as webhook_module
from fcw_py_lib.service.webhook import (
    WebhookFormat,
    WebhookSender,
    WebhookService,
    build_webhook_signature,
    verify_webhook_signature,
)


def _install_post(monkeypatch, responses):
    calls = []

    async def fake_post(url, **kwargs):
        calls.append({"url": url, **kwargs})
        index = min(len(calls) - 1, len(responses) - 1)
        item = responses[index]
        if isinstance(item, Exception):
            raise item
        return item

    monkeypatch.setattr(webhook_module.Requested, "post", fake_post)
    return calls


async def test_sender_custom_ugc_format_signature_and_ssrf_pin(monkeypatch):
    monkeypatch.setattr(webhook_guard, "_resolve_ips", lambda hostname: ["1.2.3.4"])
    monkeypatch.setattr(webhook_guard, "WEBHOOK_ALLOWED_DOMAINS", ())
    target = webhook_guard.WebhookTarget(hostname="api.furcw.net", ip="1.2.3.4")
    sentinel = object()
    monkeypatch.setattr(webhook_module, "build_pinned_transport", lambda value: sentinel)
    monkeypatch.setattr(
        webhook_module,
        "resolve_webhook_target",
        lambda url, allowed_domains=None: (None, target),
    )
    calls = _install_post(monkeypatch, [httpx.Response(200, json={"ok": True})])

    fmt = WebhookFormat(
        signature_header="X-UGC-Signature",
        timestamp_header="X-UGC-Timestamp",
        event_header="X-UGC-Event",
        delivery_header=None,
        signature_prefix="sha256=",
        timestamp_field="timestamp",
        user_agent=None,
    )
    sender = WebhookSender(
        timeout=5.0,
        max_attempts=2,
        retry_backoff=0,
        format=fmt,
        ssrf_protect=True,
        body_keyword="content",
    )
    result = await sender.send(
        "https://api.furcw.net/hook",
        "image.status.changed",
        {"fid": "x"},
        secret="s",
        timestamp=1000,
    )

    assert result["status"] == "success"
    assert result["attempts"] == 1
    assert result["response_code"] == 200
    assert len(calls) == 1
    call = calls[0]
    assert call["content"] == '{"event":"image.status.changed","timestamp":1000,"data":{"fid":"x"}}'
    assert call["transport"] is sentinel
    assert "data" not in call
    assert call["timeout"] == 5.0
    assert call["return_response"] is True
    headers = call["headers"]
    assert "User-Agent" not in headers
    assert headers["Content-Type"] == "application/json"
    assert headers["X-UGC-Event"] == "image.status.changed"
    assert headers["X-UGC-Timestamp"] == "1000"
    assert "X-UGC-Delivery" not in headers
    assert headers["X-UGC-Signature"] == build_webhook_signature("s", 1000, call["content"])
    assert verify_webhook_signature(
        "s",
        call["content"],
        headers["X-UGC-Signature"],
        1000,
        tolerance=10,
        now=1000,
    )


async def test_sender_ssrf_skips_unsafe_url(monkeypatch):
    monkeypatch.setattr(webhook_guard, "_resolve_ips", lambda hostname: ["127.0.0.1"])
    called = []

    async def fake_post(*args, **kwargs):
        called.append((args, kwargs))

    monkeypatch.setattr(webhook_module.Requested, "post", fake_post)
    sender = WebhookSender(ssrf_protect=True, max_attempts=2, retry_backoff=0, body_keyword="content")
    result = await sender.send("https://evil.example/hook", "event", {"n": 1})

    assert result["status"] == "failed"
    assert result["attempts"] == 0
    assert "回调地址不安全" in result["error"]
    assert called == []


async def test_sender_retry_modes(monkeypatch):
    sender = WebhookSender(max_attempts=2, retry_backoff=0, body_keyword="content")
    calls = _install_post(monkeypatch, [httpx.Response(400, text="bad"), httpx.Response(200)])
    result = await sender.send("https://example.com/hook", "event", {})
    assert result["status"] == "failed"
    assert result["attempts"] == 1
    assert len(calls) == 1

    sender_all = WebhookSender(
        max_attempts=2,
        retry_backoff=0,
        retry_all_failures=True,
        body_keyword="content",
    )
    calls = _install_post(monkeypatch, [httpx.Response(400, text="bad"), httpx.Response(200)])
    result = await sender_all.send("https://example.com/hook", "event", {})
    assert result["status"] == "success"
    assert result["attempts"] == 2
    assert len(calls) == 2


async def test_sender_dict_failure_and_exception(monkeypatch):
    sender = WebhookSender(max_attempts=2, retry_backoff=0, body_keyword="content")
    calls = _install_post(
        monkeypatch,
        [{"status_code": 504, "message": "Request timed out"}, RuntimeError("network down")],
    )
    result = await sender.send("https://example.com/hook", "event", {})
    assert result["status"] == "failed"
    assert result["attempts"] == 2
    assert len(calls) == 2
    assert "network down" in result["error"]


async def test_service_format_override_applies_to_dispatch(monkeypatch, tmp_path):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from fcw_py_lib.database import Base
    from fcw_py_lib.models import WebhookCreateModel

    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    session = Session(engine)
    monkeypatch.setattr(webhook_module, "get_session", lambda: session)
    service = WebhookService(
        max_attempts=1,
        retry_backoff=0,
        body_keyword="content",
        webhook_format=WebhookFormat(
            signature_header="X-UGC-Signature",
            timestamp_header="X-UGC-Timestamp",
            event_header="X-UGC-Event",
            delivery_header=None,
            timestamp_field="timestamp",
            user_agent=None,
        ),
    )
    service.create_webhook_service(
        "alice",
        WebhookCreateModel(
            name="ugc",
            url="https://example.com/hook",
            events=["image.status.changed"],
        ),
    )
    calls = _install_post(monkeypatch, [httpx.Response(200)])

    result = await service.dispatch_event_service("image.status.changed", {"fid": "x"}, owner_id="alice")
    assert result.data["success"] == 1
    assert "content" in calls[0]
    parsed = json.loads(calls[0]["content"])
    assert parsed["timestamp"] == int(calls[0]["headers"]["X-UGC-Timestamp"])
    assert "X-UGC-Signature" in calls[0]["headers"]
    session.close()
