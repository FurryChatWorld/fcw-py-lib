"""通用响应包与统一错误模型。"""

from typing import Generic, Optional, TypeVar

from pydantic import BaseModel, ConfigDict, Field

T = TypeVar("T")


class Envelope(BaseModel, Generic[T]):
    """统一成功响应包：state=success / code=0，data 为业务数据。"""

    state: str = Field(..., examples=["success"], description="响应状态，成功时恒为 success")
    message: str = Field(..., examples=["操作成功"], description="提示信息")
    code: int = Field(..., examples=[0], description="业务状态码，成功时恒为 0")
    data: Optional[T] = Field(None, description="业务数据，结构随接口不同而不同")


class ErrorTraceData(BaseModel):
    """错误附随数据：恒含 trace_id，允许个别分支带额外键。"""

    model_config = ConfigDict(extra="allow")

    trace_id: str = Field(..., description="请求追踪 ID（与响应头 X-Trace-Id 一致）")
    status: Optional[bool] = Field(None, description="仅鉴权类错误返回 false")


class ApiErrorDetail(BaseModel):
    """统一错误响应体。"""

    model_config = ConfigDict(extra="allow")

    state: str = Field(..., examples=["error"], description="响应状态，错误时恒为 error")
    code: str = Field(..., examples=["API.Access.Denied"], description="业务错误码")
    message: str = Field(..., description="错误提示信息")
    data: Optional[ErrorTraceData] = Field(None, description="附随数据，错误时通常包含 trace_id")


class ApiErrorResponse(BaseModel):
    """非 2xx 响应体（422 参数校验错误的 detail 为错误数组，结构不同）。"""

    detail: ApiErrorDetail = Field(..., description="错误详情")
