from functools import wraps
from typing import Annotated

from fastapi import Request
from pydantic import BeforeValidator

from .api_response import ApiResponse
from .deps import is_msgpack
from .msgpack_codec import pack_bytes
from .validators import coerce_hex_bytes

HexBytes = Annotated[bytes, BeforeValidator(coerce_hex_bytes)]


def walk_bytes(obj, as_msgpack: bool):
    if isinstance(obj, dict):
        return {k: walk_bytes(v, as_msgpack) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [walk_bytes(v, as_msgpack) for v in obj]
    if isinstance(obj, bytes):
        return pack_bytes(obj, as_msgpack)
    return obj


def auto_bytes_response(func):
    """自动把 ApiResponse.data 中的 bytes 编码为 hex 或 MessagePack 标记。"""

    @wraps(func)
    async def wrapper(*args, **kwargs):
        result = await func(*args, **kwargs)
        if not isinstance(result, ApiResponse) or result.data is None:
            return result
        request = kwargs.get("request") or next(
            (a for a in args if isinstance(a, Request)), None
        )
        if request is None:
            return result
        as_msgpack = await is_msgpack(request)
        try:
            result.data = walk_bytes(result.data, as_msgpack)
        except Exception as exc:
            ApiResponse.error(
                "InternalError",
                f"响应数据序列化失败 \r\n 错误原因：{exc}",
                code=500,
            )
        return result

    return wrapper


__all__ = ["HexBytes", "auto_bytes_response", "walk_bytes"]
