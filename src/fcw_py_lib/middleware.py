import ipaddress
import time as time_module
from typing import Mapping, Optional

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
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


class SecurityHeadersMiddleware:
    """统一注入安全响应头（防 MIME 嗅探、点击劫持与敏感响应缓存）。

    - 默认注入 ``X-Content-Type-Options`` / ``X-Frame-Options`` /
      ``Referrer-Policy`` / ``Cache-Control``；
    - HSTS 仅在 https 请求上下发，避免本地 http 开发被浏览器强制升级；
    - 使用 ``setdefault``：路由已显式设置的同名响应头不会被覆盖；
    - 可通过 ``headers`` 覆盖默认响应头集合，或通过 ``hsts=False`` 关闭 HSTS。
    """

    DEFAULT_HEADERS = {
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cache-Control": "no-store",
    }
    DEFAULT_HSTS = "max-age=31536000; includeSubDomains"

    def __init__(
        self,
        app: ASGIApp,
        *,
        headers: Optional[Mapping[str, str]] = None,
        hsts: bool = True,
        hsts_header: str = "max-age=31536000; includeSubDomains",
    ):
        self.app = app
        self.headers = dict(self.DEFAULT_HEADERS if headers is None else headers)
        self.hsts = hsts
        self.hsts_header = hsts_header

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_security_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in self.headers.items():
                    headers.setdefault(name, value)
                if self.hsts and scope.get("scheme") == "https":
                    headers.setdefault("Strict-Transport-Security", self.hsts_header)
            await send(message)

        await self.app(scope, receive, send_with_security_headers)


class BodySizeLimitMiddleware:
    """请求体大小上限中间件（防超大请求体内存放大）。

    先按 Content-Length 快速拒绝；无或谎报 Content-Length 时在中间件内缓冲并
    累计实际字节，超限直接短路返回 413（不依赖向下游抛异常——FastAPI 会把
    body 读取期异常吞成 400）。未超限则把缓冲的消息回放给下游。

    默认上限读取 :data:`fcw_py_lib.settings.MAX_REQUEST_BODY_BYTES`（可选环境变量
    ``MAX_REQUEST_BODY_BYTES``，默认 1MB），也可通过构造参数 ``max_bytes`` 覆盖。
    """

    def __init__(
        self,
        app: ASGIApp,
        max_bytes: Optional[int] = None,
        *,
        status_code: int = 413,
        response_body: Optional[dict] = None,
    ):
        self.app = app
        self.max_bytes = settings.MAX_REQUEST_BODY_BYTES if max_bytes is None else max_bytes
        if self.max_bytes <= 0:
            raise ValueError("max_bytes must be positive")
        self.status_code = status_code
        self.response_body = response_body

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        content_length = Headers(scope=scope).get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > self.max_bytes:
            await self._reject(scope, receive, send)
            return

        buffered = []
        total = 0
        while True:
            message = await receive()
            if message["type"] == "http.disconnect":
                return
            if message["type"] != "http.request":
                buffered.append(message)
                break
            total += len(message.get("body", b""))
            if total > self.max_bytes:
                await self._reject(scope, receive, send)
                return
            buffered.append(message)
            if not message.get("more_body", False):
                break

        iterator = iter(buffered)

        async def replay_receive():
            try:
                return next(iterator)
            except StopIteration:
                return {"type": "http.request", "body": b"", "more_body": False}

        await self.app(scope, replay_receive, send)

    async def _reject(self, scope: Scope, receive: Receive, send: Send):
        content = self.response_body
        if content is None:
            content = {
                "detail": {
                    "state": "error",
                    "code": "Request.Body.TooLarge",
                    "message": "请求体过大",
                    "data": None,
                }
            }
        resp = JSONResponse(status_code=self.status_code, content=content)
        await resp(scope, receive, send)


__all__ = [
    "BodySizeLimitMiddleware",
    "DatabaseSessionMiddleware",
    "RateLimitMiddleware",
    "SecurityHeadersMiddleware",
    "get_client_ip",
    "resolve_forwarded_ip",
]
