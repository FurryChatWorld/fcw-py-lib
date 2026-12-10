import ipaddress

import pytest

from fcw_py_pip import middleware as mw


def _scope(peer: str, headers: dict | None = None) -> dict:
    return {
        "type": "http",
        "client": (peer, 12345),
        "headers": [(k.lower().encode(), v.encode()) for k, v in (headers or {}).items()],
    }


@pytest.fixture
def trusted_proxy(monkeypatch):
    monkeypatch.setattr(
        mw,
        "_TRUSTED_PROXY_NETWORKS",
        [
            ipaddress.ip_network("127.0.0.1/32"),
            ipaddress.ip_network("10.0.0.0/8"),
            ipaddress.ip_network("2001:db8::/32"),
        ],
    )


@pytest.fixture
def no_trusted_proxy(monkeypatch):
    monkeypatch.setattr(mw, "_TRUSTED_PROXY_NETWORKS", [])


def test_normalize_ip():
    assert mw._normalize_ip(" 1.2.3.4 ") == "1.2.3.4"
    assert mw._normalize_ip("::ffff:1.2.3.4") == "1.2.3.4"
    assert mw._normalize_ip("2001:db8::1") == "2001:db8::1"
    assert mw._normalize_ip("not-an-ip") is None
    assert mw._normalize_ip("999.1.1.1") is None


def test_untrusted_peer_ignores_forwarded_headers(no_trusted_proxy):
    scope = _scope("203.0.113.9", {"x-real-ip": "1.1.1.1", "x-forwarded-for": "2.2.2.2"})
    assert mw.get_client_ip(scope) == "203.0.113.9"


def test_trusted_peer_prefers_x_real_ip(trusted_proxy):
    scope = _scope("127.0.0.1", {"x-real-ip": "1.1.1.1", "x-forwarded-for": "2.2.2.2"})
    assert mw.get_client_ip(scope) == "1.1.1.1"


def test_trusted_peer_skips_trusted_hops_in_xff(trusted_proxy):
    scope = _scope("10.0.0.5", {"x-forwarded-for": "1.1.1.1, 10.0.0.2, 10.0.0.3"})
    assert mw.get_client_ip(scope) == "1.1.1.1"


def test_trusted_peer_with_only_trusted_hops_uses_first(trusted_proxy):
    scope = _scope("10.0.0.5", {"x-forwarded-for": "10.0.0.1, 10.0.0.2"})
    assert mw.get_client_ip(scope) == "10.0.0.1"


def test_invalid_x_real_ip_falls_back_to_xff(trusted_proxy):
    scope = _scope("127.0.0.1", {"x-real-ip": "garbage", "x-forwarded-for": "3.3.3.3"})
    assert mw.get_client_ip(scope) == "3.3.3.3"


def test_ipv4_mapped_peer_is_normalized(trusted_proxy):
    scope = _scope("::ffff:127.0.0.1", {"x-real-ip": "4.4.4.4"})
    assert mw.get_client_ip(scope) == "4.4.4.4"


def test_no_client_falls_back_to_unknown():
    assert mw.get_client_ip({"type": "http", "headers": []}) == "unknown"


def test_resolve_forwarded_ip_prefers_real_ip_without_trust_check(no_trusted_proxy):
    headers = {"x-real-ip": "5.5.5.5", "x-forwarded-for": "6.6.6.6"}
    assert mw.resolve_forwarded_ip(headers) == "5.5.5.5"


def test_resolve_forwarded_ip_uses_first_valid_xff(no_trusted_proxy):
    headers = {"x-forwarded-for": "bad, 7.7.7.7, 8.8.8.8"}
    assert mw.resolve_forwarded_ip(headers) == "7.7.7.7"


def test_resolve_forwarded_ip_falls_back():
    assert mw.resolve_forwarded_ip({}, fallback="9.9.9.9") == "9.9.9.9"
    assert mw.resolve_forwarded_ip({}) == "-"
