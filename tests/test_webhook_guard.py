import asyncio
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import httpcore
import httpx
import pytest

from fcw_py_lib import webhook_guard
from fcw_py_lib.webhook_guard import (
    PinnedIPTransport,
    WebhookTarget,
    resolve_webhook_target,
    webhook_url_rejection_reason,
)


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    monkeypatch.setattr(webhook_guard, "_resolve_ips", lambda hostname: ["1.2.3.4"])
    monkeypatch.setattr(webhook_guard, "WEBHOOK_ALLOWED_DOMAINS", ())


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1/hook",
        "http://10.0.0.1/hook",
        "http://192.168.1.1/hook",
        "http://172.16.0.1/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://100.64.1.1/hook",
        "http://[::ffff:100.64.0.1]/hook",
        "http://[0:0:0:0:0:ffff:6440:1]/hook",
        "http://[::ffff:127.0.0.1]/hook",
        "http://0.0.0.0/hook",
        "http://[::1]/hook",
        "http://[fe80::1]/hook",
        "http://224.0.0.1/hook",
    ],
)
def test_rejects_internal_ip_literals(url):
    assert webhook_url_rejection_reason(url) is not None


@pytest.mark.parametrize(
    "url",
    [
        "https://8.8.8.8/hook",
        "http://1.2.3.4:8080/hook",
    ],
)
def test_accepts_public_ip_literals(url):
    assert webhook_url_rejection_reason(url) is None


@pytest.mark.parametrize(
    "url",
    [
        "ftp://example.com/hook",
        "file:///etc/passwd",
        "gopher://example.com/",
        "dict://example.com/",
        "https://user:pass@example.com/hook",
        "https:///hook",
        "",
        None,
    ],
)
def test_rejects_bad_scheme_userinfo_or_host(url):
    assert webhook_url_rejection_reason(url) is not None


def test_accepts_public_domain():
    assert webhook_url_rejection_reason("https://api.furcw.net/api/v1/images/status-callback") is None


def test_rejects_domain_resolving_to_internal_ip(monkeypatch):
    monkeypatch.setattr(webhook_guard, "_resolve_ips", lambda hostname: ["169.254.169.254"])
    assert webhook_url_rejection_reason("https://evil.example.com/hook") is not None


def test_rejects_when_any_resolved_ip_is_internal(monkeypatch):
    monkeypatch.setattr(webhook_guard, "_resolve_ips", lambda hostname: ["1.2.3.4", "10.0.0.1"])
    assert webhook_url_rejection_reason("https://mixed.example.com/hook") is not None


def test_rejects_when_dns_fails(monkeypatch):
    def _fail(hostname):
        raise OSError("dns failed")

    monkeypatch.setattr(webhook_guard, "_resolve_ips", _fail)
    assert webhook_url_rejection_reason("https://nx.example.com/hook") is not None


def test_domain_allowlist(monkeypatch):
    monkeypatch.setattr(webhook_guard, "WEBHOOK_ALLOWED_DOMAINS", ("furcw.net",))
    assert webhook_url_rejection_reason("https://api.furcw.net/hook") is None
    assert webhook_url_rejection_reason("https://furcw.net/hook") is None
    assert webhook_url_rejection_reason("https://evil.com/hook") is not None
    assert webhook_url_rejection_reason("https://evilfurcw.net/hook") is not None


def test_explicit_allowed_domains_overrides_global(monkeypatch):
    monkeypatch.setattr(webhook_guard, "WEBHOOK_ALLOWED_DOMAINS", ("furcw.net",))
    assert webhook_url_rejection_reason("https://api.example.com/hook", allowed_domains=("example.com",)) is None


def test_resolve_webhook_target_keeps_validated_fallback_ips(monkeypatch):
    monkeypatch.setattr(
        webhook_guard, "_resolve_ips", lambda hostname: ["1.2.3.4", "5.6.7.8", "1.2.3.4"]
    )
    reason, target = resolve_webhook_target("https://dual.example/hook")
    assert reason is None
    assert target == WebhookTarget(hostname="dual.example", ip="1.2.3.4", fallback_ips=("5.6.7.8",))


def test_pinned_backend_normalizes_idn_and_trailing_dot_host():
    normalize = webhook_guard._PinnedIPBackend._normalize_host
    assert normalize("REBIND.EXAMPLE.") == "rebind.example"
    assert normalize("例子.测试") == normalize("xn--fsqu00a.xn--0zwm56d")
    assert normalize("::1") == "::1"


def test_pinned_backend_tries_validated_ips_and_fails_closed_on_other_host(monkeypatch):
    calls = []

    async def fake_connect(self, host, port, timeout=None, local_address=None, socket_options=None):
        calls.append(host)
        if host == "1.2.3.4":
            raise httpcore.ConnectError("first address unreachable")
        return "stream"

    monkeypatch.setattr(httpcore.AnyIOBackend, "connect_tcp", fake_connect)
    backend = webhook_guard._PinnedIPBackend("rebind.example", "1.2.3.4", fallback_ips=("5.6.7.8",))

    assert asyncio.run(backend.connect_tcp("REBIND.EXAMPLE.", 443)) == "stream"
    assert calls == ["1.2.3.4", "5.6.7.8"]

    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("other.example", 443))
    assert calls == ["1.2.3.4", "5.6.7.8"]


def test_pinned_transport_connects_to_validated_ip_without_dns_rebind():
    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            received["path"] = self.path
            received["host"] = self.headers.get("Host")
            received["body"] = self.rfile.read(length)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        async def send():
            transport = PinnedIPTransport("rebind.example", "127.0.0.1")
            async with httpx.AsyncClient(transport=transport) as client:
                return await client.post(
                    f"http://rebind.example:{port}/hook?x=1",
                    content=b"payload",
                )

        response = asyncio.run(send())
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    assert response.status_code == 200
    assert response.json() == {"ok": True}
    assert received["path"] == "/hook?x=1"
    assert received["host"] == f"rebind.example:{port}"
    assert received["body"] == b"payload"
