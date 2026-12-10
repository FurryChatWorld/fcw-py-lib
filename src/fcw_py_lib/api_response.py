from typing import Any, NoReturn, Optional

from fastapi import HTTPException, status
from pydantic import BaseModel, ConfigDict


class ApiResponse(BaseModel):
    """统一响应包。"""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    state: str
    message: str
    code: int
    data: Optional[Any] = None

    @classmethod
    def success(cls, message: str, data: Any = None) -> "ApiResponse":
        """返回成功响应。"""
        return cls(state="success", message=message, code=0, data=data)

    @classmethod
    def error(
        cls,
        error_message: str,
        message: str,
        code: int = status.HTTP_400_BAD_REQUEST,
        data: Any = None,
    ) -> NoReturn:
        """抛出统一的 HTTPException，默认状态码为 400。"""
        raise HTTPException(
            status_code=code,
            detail={
                "state": "error",
                "code": error_message,
                "message": message,
                "data": data,
            },
        )


__all__ = ["ApiResponse"]
