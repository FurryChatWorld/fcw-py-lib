from fastapi import HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .context import trace_id_var


def create_validation_exception_handler(*, sanitize: bool = False):
    """创建 422 校验异常处理器。

    ``sanitize=False``（默认）保持旧行为，返回完整的 FastAPI 校验错误（含
    ``input`` / ``ctx``）；``sanitize=True`` 只返回 ``loc`` / ``msg`` / ``type``，
    避免令牌、密钥等敏感输入被回显到响应体、日志或 APM。
    """

    async def handler(request: Request, exc: RequestValidationError):
        errors = exc.errors()
        if sanitize:
            sanitized = [
                {"loc": err.get("loc"), "msg": err.get("msg"), "type": err.get("type")}
                for err in errors
            ]
            return JSONResponse(status_code=422, content={"detail": jsonable_encoder(sanitized)})

        for err in errors:
            if isinstance(err.get("input"), bytes):
                err["input"] = err["input"].hex()
            ctx = err.get("ctx")
            if isinstance(ctx, dict) and isinstance(ctx.get("error"), Exception):
                ctx["error"] = str(ctx["error"])
        return JSONResponse(status_code=422, content={"detail": jsonable_encoder(errors)})

    return handler


validation_exception_handler = create_validation_exception_handler()
sanitized_validation_exception_handler = create_validation_exception_handler(sanitize=True)


async def http_exception_handler(request: Request, exc: HTTPException):
    trace_id = trace_id_var.get()
    detail = exc.detail
    if isinstance(detail, dict):
        if detail.get("data") is None:
            detail["data"] = {"trace_id": trace_id}
        elif isinstance(detail["data"], dict):
            detail["data"]["trace_id"] = trace_id
    return JSONResponse(status_code=exc.status_code, content={"detail": detail})


__all__ = [
    "create_validation_exception_handler",
    "http_exception_handler",
    "sanitized_validation_exception_handler",
    "validation_exception_handler",
]
