import ipaddress
import time as time_module

from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

from . import settings


def _get_request_session_var():
    # 延迟导入，避免仅使用 RateLimitMiddleware 时也强制安装数据库依赖。
    from .database.config import _request_session

    return _request_session


class DatabaseSessionMiddleware:
    """请求级数据库 session 生命周期管理。"""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        request_session = _get_request_session_var()
        token = request_session.set(None)
        try:
            await self.app(scope, receive, send)
        finally:
            session = request_session.get()
            if session is not None:
                session.close()
            request_session.reset(token)


_rate_store: dict[str, list[float]] = {}
_rate_sweep_interval = max(settings.RATE_LIMIT_WINDOW, 60)
_last_rate_sweep = time_module.time()

_TRUSTED_PROXY_NETWORKS: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
for _proxy in settings.TRUSTED_PROXIES:
    try:
        _TRUSTED_PROXY_NETWORKS.append(ipaddress.ip_network(str(_proxy).strip(), strict=False))
    except ValueError:
        continue


def _normalize_ip(value: str) -> str | None:
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def _is_trusted_proxy(value: str) -> bool:
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(addr in network for network in _TRUSTED_PROXY_NETWORKS)


def _sweep_rate_store(now: float) -> None:
    global _last_rate_sweep
    if now - _last_rate_sweep < _rate_sweep_interval:
        return
    _last_rate_sweep = now
    cutoff = now - settings.RATE_LIMIT_WINDOW
    stale = [ip for ip, records in _rate_store.items() if not records or records[-1] <= cutoff]
    for ip in stale:
        _rate_store.pop(ip, None)


def resolve_forwarded_ip(headers, fallback: str = "-") -> str:
    """解析反向代理传递的客户端 IP，不校验 TRUSTED_PROXIES。

    仅用于日志打印：优先 X-Real-IP，其次 X-Forwarded-For 的第一个合法地址。
    """
    real_ip = headers.get("x-real-ip")
    if real_ip:
        for part in real_ip.split(","):
            normalized = _normalize_ip(part)
            if normalized:
                return normalized

    forwarded = headers.get("x-forwarded-for")
    if forwarded:
        for part in forwarded.split(","):
            normalized = _normalize_ip(part)
            if normalized:
                return normalized

    return fallback


def get_client_ip(scope: Scope) -> str:
    """解析客户端 IP。

    直连对端为可信代理时，优先取 X-Real-IP，其次取 X-Forwarded-For 链中
    第一个非可信代理地址；否则直接使用连接地址，避免伪造请求头污染日志与限流。
    """
    client = scope.get("client")
    peer_ip = _normalize_ip(client[0]) if client else None
    headers = dict(scope.get("headers", []))

    if peer_ip and _is_trusted_proxy(peer_ip):
        real_ip = headers.get(b"x-real-ip")
        if real_ip:
            normalized = _normalize_ip(real_ip.decode(errors="ignore"))
            if normalized:
                return normalized

        forwarded = headers.get(b"x-forwarded-for")
        if forwarded:
            chain = [ip for ip in (_normalize_ip(part) for part in forwarded.decode(errors="ignore").split(",")) if ip]
            for hop in reversed(chain):
                if not _is_trusted_proxy(hop):
                    return hop
            if chain:
                return chain[0]

    if peer_ip:
        return peer_ip
    if client:
        return client[0]
    return "unknown"


class RateLimitMiddleware:
    """基于客户端 IP 的简单内存限流。"""

    def __init__(self, app: ASGIApp):
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        client_ip = get_client_ip(scope)
        now = time_module.time()

        records = [t for t in _rate_store.get(client_ip, []) if now - t < settings.RATE_LIMIT_WINDOW]
        if records:
            _rate_store[client_ip] = records
        else:
            _rate_store.pop(client_ip, None)

        if len(records) >= settings.RATE_LIMIT_MAX:
            resp = JSONResponse(
                status_code=429,
                content={
                    "detail": {
                        "state": "error",
                        "code": "RateLimit.Exceeded",
                        "message": "请求过于频繁，请稍后再试",
                        "data": None,
                    }
                },
            )
            await resp(scope, receive, send)
        else:
            records.append(now)
            _rate_store[client_ip] = records
            await self.app(scope, receive, send)

        _sweep_rate_store(now)


__all__ = [
    "DatabaseSessionMiddleware",
    "RateLimitMiddleware",
    "get_client_ip",
    "resolve_forwarded_ip",
]
