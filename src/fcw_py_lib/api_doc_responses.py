"""共享 OpenAPI 错误响应文档块（仅用于文档，不参与运行时逻辑）。"""

from .models import ApiErrorResponse

TOKEN_ERRORS = {
    401: {
        "model": ApiErrorResponse,
        "description": "未携带访问令牌，或令牌无效、已过期（Token.Expired）、已吊销、不属于本应用（Token.Verify.*）",
    },
    404: {
        "model": ApiErrorResponse,
        "description": "访问令牌在本地会话中不存在（Token.Verify.NotFound）",
    },
}

DENIED = {
    403: {
        "model": ApiErrorResponse,
        "description": "无权访问此接口（API.Access.Denied）",
    },
}

AUTH_ERRORS = TOKEN_ERRORS | DENIED

INTERNAL_ERROR = {
    500: {
        "model": ApiErrorResponse,
        "description": "服务器内部错误（Internal Server Error）",
    },
}

__all__ = ["AUTH_ERRORS", "DENIED", "INTERNAL_ERROR", "TOKEN_ERRORS"]
