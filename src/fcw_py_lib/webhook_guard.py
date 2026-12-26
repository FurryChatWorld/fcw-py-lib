"""Webhook 回调地址 SSRF 防护。

UGC 等项目会主动向用户配置的回调地址发起 POST。若不校验，被滥用的管理接口
或误配置可让服务访问内网/云元数据地址（如 169.254.169.254），形成 SSRF。

配置时与发送时都应校验，发送时用于防 DNS rebinding 与历史脏配置：
- 仅允许 http/https，拒绝 userinfo 与空主机名；
- 解析主机名，任一解析结果为私网/环回/链路本地/保留/组播/未指定地址即拒绝；
- 配置 ``WEBHOOK_ALLOWED_DOMAINS`` 时额外要求主机名落在域名后缀白名单内；
- DNS 解析失败按不安全处理（fail-closed）；
- 发送时只解析并校验一次，把 TCP 连接固定到已校验 IP，避免二次解析被 rebinding。
"""

import ipaddress
import socket
from dataclasses import dataclass
from typing import Iterable, Optional
from urllib.parse import urlsplit

import httpcore
import httpx

from . import settings

# 保留模块级变量，便于运行时测试或按需覆盖域名白名单。
WEBHOOK_ALLOWED_DOMAINS: tuple[str, ...] = settings.WEBHOOK_ALLOWED_DOMAINS

# CGNAT 段（100.64.0.0/10）：Python 3.10 的 is_private 未覆盖，显式拒绝
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")


@dataclass(frozen=True)
class WebhookTarget:
    """已通过 SSRF 校验的回调目标：发送时固定连接已校验 IP，保留 hostname 用于 Host/SNI/证书校验。"""

    hostname: str
    ip: str
    fallback_ips: tuple[str, ...] = ()


def _is_forbidden_ip(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_text)
    except ValueError:
        return True
    # IPv4-mapped IPv6（::ffff:100.64.0.1）在 Python 3.10 的 is_private 等属性上
    # 不会识别内网/CGNAT 网段，必须先解包为 IPv4 再统一判断。
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
        or (addr.version == 4 and addr in _CGNAT_NETWORK)
    )


def _resolve_ips(hostname: str) -> list:
    infos = socket.getaddrinfo(hostname, None)
    return [info[4][0] for info in infos]


def _normalize_allowed_domains(allowed_domains: Optional[Iterable[str]]) -> tuple[str, ...]:
    if allowed_domains is None:
        return WEBHOOK_ALLOWED_DOMAINS
    return tuple(
        domain.strip().lower().strip(".")
        for domain in allowed_domains
        if isinstance(domain, str) and domain.strip().strip(".")
    )


def _domain_allowed(hostname: str, allowed_domains: Optional[Iterable[str]] = None) -> bool:
    domains = _normalize_allowed_domains(allowed_domains)
    if not domains:
        return True
    host = hostname.lower().rstrip(".")
    return any(host == domain or host.endswith("." + domain) for domain in domains)


def resolve_webhook_target(
    url: str,
    allowed_domains: Optional[Iterable[str]] = None,
) -> tuple[Optional[str], Optional[WebhookTarget]]:
    """校验回调地址并返回 (拒绝原因, 固定连接目标)。

    成功时只解析一次 DNS，并返回已校验的固定 IP；调用方必须用
    build_pinned_transport 连接该 IP，不能在发送阶段重新解析主机名。
    """
    if not url or not isinstance(url, str):
        return "callback_url 为空", None
    try:
        parts = urlsplit(url)
    except ValueError:
        return "callback_url 无法解析", None
    if parts.scheme not in ("http", "https"):
        return "仅允许 http/https 协议", None
    if parts.username or parts.password:
        return "callback_url 不允许携带 userinfo", None
    hostname = parts.hostname
    if not hostname:
        return "callback_url 缺少主机名", None
    if not _domain_allowed(hostname, allowed_domains):
        return "主机名不在 WEBHOOK_ALLOWED_DOMAINS 白名单内", None

    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        literal = None
    if literal is not None:
        ips = [str(literal)]
    else:
        try:
            ips = _resolve_ips(hostname)
        except OSError:
            return "主机名解析失败", None
        if not ips:
            return "主机名解析结果为空", None
    for ip_text in ips:
        if _is_forbidden_ip(ip_text):
            return f"解析到内网/保留地址: {ip_text}", None
    ordered_ips = tuple(dict.fromkeys(ips))
    return None, WebhookTarget(
        hostname=hostname,
        ip=ordered_ips[0],
        fallback_ips=ordered_ips[1:],
    )


def webhook_url_rejection_reason(
    url: str,
    allowed_domains: Optional[Iterable[str]] = None,
):
    """返回拒绝原因字符串；None 表示可安全访问。"""
    reason, _ = resolve_webhook_target(url, allowed_domains=allowed_domains)
    return reason


class _PinnedIPBackend(httpcore.AsyncNetworkBackend):
    """只对原始主机名做 IP 固定，不改变 TLS SNI/证书校验使用的 hostname。"""

    def __init__(self, hostname: str, ip: str, fallback_ips: tuple[str, ...] = ()):
        self._hostname = self._normalize_host(hostname)
        self._ips = tuple(dict.fromkeys((ip, *fallback_ips)))
        self._backend = httpcore.AnyIOBackend()

    @staticmethod
    def _normalize_host(host: str) -> str:
        normalized = host.strip().rstrip(".").lower()
        if ":" in normalized:
            # IPv6 字面量不做 IDNA 编码
            return normalized
        try:
            return normalized.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return normalized

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout=None,
        local_address=None,
        socket_options=None,
    ):
        # 只允许连接校验时的原主机名；任何意外主机（如未来误开重定向）直接拒绝，
        # 绝不能回退到正常 DNS 解析，否则会重新引入 DNS rebinding。
        if self._normalize_host(host) != self._hostname:
            raise httpcore.ConnectError(
                f"pinned webhook transport refuses unexpected host: {host}"
            )
        last_error = None
        for target_ip in self._ips:
            try:
                return await self._backend.connect_tcp(
                    host=target_ip,
                    port=port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except (httpcore.ConnectError, httpcore.ConnectTimeout) as exc:
                last_error = exc
        if last_error is not None:
            raise last_error
        raise httpcore.ConnectError("no validated IP available")

    async def connect_unix_socket(
        self,
        path: str,
        timeout=None,
        socket_options=None,
    ):
        return await self._backend.connect_unix_socket(
            path=path,
            timeout=timeout,
            socket_options=socket_options,
        )

    async def sleep(self, seconds: float) -> None:
        await self._backend.sleep(seconds)


class PinnedIPTransport(httpx.AsyncHTTPTransport):
    """连接固定 IP 的 httpx 传输层，同时保留原 URL 的 Host 与 HTTPS SNI/证书校验。"""

    def __init__(
        self,
        hostname: str,
        ip: str,
        verify: bool = True,
        fallback_ips: tuple[str, ...] = (),
    ):
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=verify),
            network_backend=_PinnedIPBackend(hostname, ip, fallback_ips),
            max_connections=1,
            max_keepalive_connections=0,
        )


def build_pinned_transport(target: WebhookTarget) -> PinnedIPTransport:
    return PinnedIPTransport(
        target.hostname,
        target.ip,
        fallback_ips=target.fallback_ips,
    )


__all__ = [
    "PinnedIPTransport",
    "WEBHOOK_ALLOWED_DOMAINS",
    "WebhookTarget",
    "build_pinned_transport",
    "resolve_webhook_target",
    "webhook_url_rejection_reason",
]
