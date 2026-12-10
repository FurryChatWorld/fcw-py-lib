from fastapi import HTTPException, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from .context import trace_id_var


async def validation_exception_handler(request: Request, exc: RequestValidationError):
    errors = exc.errors()
    for err in errors:
        if isinstance(err.get("input"), bytes):
            err["input"] = err["input"].hex()
        ctx = err.get("ctx")
        if isinstance(ctx, dict) and isinstance(ctx.get("error"), Exception):
            ctx["error"] = str(ctx["error"])
    return JSONResponse(status_code=422, content={"detail": jsonable_encoder(errors)})


async def http_exception_handler(request: Request, exc: HTTPException):
    trace_id = trace_id_var.get()
    detail = exc.detail
    if isinstance(detail, dict):
        if detail.get("data") is None:
            detail["data"] = {"trace_id": trace_id}
        elif isinstance(detail["data"], dict):
            detail["data"]["trace_id"] = trace_id
    return JSONResponse(status_code=exc.status_code, content={"detail": detail})


__all__ = ["http_exception_handler", "validation_exception_handler"]
