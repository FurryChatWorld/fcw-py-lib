from typing import Generic, Optional, TypeVar

from pydantic import BaseModel, ConfigDict, Field


class AccessModel(BaseModel):
    """本地 access 表中的令牌记录。"""

    access_token: str = Field(
        ..., min_length=64, max_length=256, description="访问令牌"
    )
    refresh_token: str = Field(
        ..., min_length=64, max_length=64, description="刷新令牌"
    )
    account: str = Field(..., min_length=3, max_length=32, description="用户账号")
    expired: Optional[int] = Field(None, ge=0, description="令牌过期时间（Unix 时间戳，秒）")


class GetTokenModel(BaseModel):
    """OIDC 授权码兑换请求。"""

    state: str = Field(
        ...,
        min_length=12,
        max_length=12,
        description="OAuth state，需与 Cookie 中的值一致",
    )
    code: str = Field(..., min_length=32, max_length=32, description="OIDC 授权码")


# ── 响应模型（供 OpenAPI 文档 / response_model 使用，不参与业务逻辑） ──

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


# ── SSO ──

class SidData(BaseModel):
    """SSO 登录 sid。"""

    sid: str = Field(..., description="SSO 登录页 sid 短链参数")


class SsoTokenData(BaseModel):
    """OIDC 授权码兑换结果（refresh_token / id_token 已移除，仅通过 Cookie 下发）。"""

    model_config = ConfigDict(extra="allow")

    access_token: str = Field(..., description="访问令牌")
    token_type: Optional[str] = Field(None, description="令牌类型，通常为 Bearer")
    expires_in: Optional[int] = Field(None, description="访问令牌有效期（秒）")
    scope: Optional[str] = Field(None, description="授权范围")
    redirect_url: Optional[str] = Field(None, description="登录完成后的前端回调地址")


class SsoRefreshData(BaseModel):
    """访问令牌刷新结果。"""

    model_config = ConfigDict(extra="allow")

    access_token: str = Field(..., description="新的访问令牌")
    token_type: Optional[str] = Field(None, description="令牌类型，通常为 Bearer")
    expires_in: Optional[int] = Field(None, description="访问令牌有效期（秒）")
    scope: Optional[str] = Field(None, description="授权范围")


class LogoutData(BaseModel):
    """退出登录结果。"""

    status: bool = Field(..., description="SSO 侧 token 是否全部撤销成功")


# 响应别名（Envelope[Xxx]）
SidResponse = Envelope[SidData]
SsoCallbackResponse = Envelope[SsoTokenData]
SsoRefreshResponse = Envelope[SsoRefreshData]
LogoutResponse = Envelope[LogoutData]


__all__ = [
    "AccessModel",
    "ApiErrorDetail",
    "ApiErrorResponse",
    "Envelope",
    "ErrorTraceData",
    "GetTokenModel",
    "LogoutData",
    "LogoutResponse",
    "SidData",
    "SidResponse",
    "SsoCallbackResponse",
    "SsoRefreshData",
    "SsoRefreshResponse",
    "SsoTokenData",
]
