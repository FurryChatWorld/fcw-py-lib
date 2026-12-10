import base64
from typing import Any

import msgpack

BYTES_MARKER = "__bytes__"


def _walk(obj: Any, fn) -> Any:
    if isinstance(obj, dict):
        if BYTES_MARKER in obj and len(obj) == 1:
            return fn(obj)
        return {k: _walk(v, fn) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_walk(v, fn) for v in obj]
    return fn(obj)


def _decode_bytes(obj: Any) -> Any:
    if isinstance(obj, bytes):
        return {BYTES_MARKER: base64.b64encode(obj).decode("ascii")}
    return obj


def _encode_bytes(obj: Any) -> Any:
    if isinstance(obj, dict) and BYTES_MARKER in obj and len(obj) == 1:
        return base64.b64decode(obj[BYTES_MARKER])
    return obj


def custom_unpack_b(data: bytes) -> Any:
    raw = msgpack.unpackb(data, raw=False)
    return _walk(raw, _decode_bytes)


def custom_pack_b(obj: Any) -> bytes:
    cleaned = _walk(obj, _encode_bytes)
    return msgpack.packb(cleaned, use_bin_type=True)


def pack_bytes(data: bytes, as_msgpack: bool) -> Any:
    """根据响应类型把 bytes 编码为 MessagePack 标记或 hex 字符串。"""
    if as_msgpack:
        return {BYTES_MARKER: base64.b64encode(data).decode("ascii")}
    return data.hex()


__all__ = ["BYTES_MARKER", "custom_pack_b", "custom_unpack_b", "pack_bytes"]
