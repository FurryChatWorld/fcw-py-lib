from fastapi import Request

_CONTENT_TYPE = "application/vnd.msgpack"


async def is_msgpack(request: Request) -> bool:
    """判断客户端是否通过 Accept 请求 MessagePack 响应。"""
    headers = request.scope.get("headers") or []
    accept_list = [v.decode("latin-1") for k, v in headers if k.lower() == b"accept"]
    return _CONTENT_TYPE in accept_list


__all__ = ["is_msgpack"]
