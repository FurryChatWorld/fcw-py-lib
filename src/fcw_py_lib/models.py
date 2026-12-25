import re
from typing import Any, Generic, Optional, TypeVar
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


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


# ── API Key ──

class ApiKeyCreateModel(BaseModel):
    """创建 API Key 请求。"""

    name: str = Field(..., min_length=1, max_length=64, description="API Key 名称")
    description: Optional[str] = Field(None, max_length=255, description="API Key 备注说明")
    scopes: list[str] = Field(default_factory=list, description="权限范围列表")
    expires_in: Optional[int] = Field(
        None,
        ge=1,
        le=10 * 365 * 24 * 3600,
        description="有效时长（秒）；不传表示永不过期",
    )

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("API Key 名称不能为空")
        return value

    @field_validator("scopes")
    @classmethod
    def validate_scopes(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for scope in value:
            scope = scope.strip()
            if not scope or len(scope) > 64:
                raise ValueError("scope 长度必须为 1-64")
            if scope not in cleaned:
                cleaned.append(scope)
        return cleaned


class ApiKeyData(BaseModel):
    """API Key 元信息（不包含明文 Key）。"""

    id: int = Field(..., description="API Key 记录 ID")
    name: str = Field(..., description="API Key 名称")
    description: Optional[str] = Field(None, description="API Key 备注说明")
    owner_id: str = Field(..., description="归属账户标识")
    key_prefix: str = Field(..., description="可公开的 Key 前缀（fcw-{应用名}-ak），用于展示")
    scopes: list[str] = Field(..., description="权限范围列表")
    is_active: bool = Field(..., description="是否启用")
    is_revoked: bool = Field(..., description="是否已撤销")
    expires_at: Optional[int] = Field(None, description="过期时间（Unix 时间戳，秒）")
    created_at: int = Field(..., description="创建时间（Unix 时间戳，秒）")
    last_used_at: Optional[int] = Field(None, description="最近使用时间（Unix 时间戳，秒）")
    revoked_at: Optional[int] = Field(None, description="撤销时间（Unix 时间戳，秒）")


class ApiKeyCreatedData(ApiKeyData):
    """创建 API Key 结果，明文 key 仅在此处返回一次。"""

    key: str = Field(..., description="完整 API Key 明文，仅在创建时返回一次")


class ApiKeyRevokeData(BaseModel):
    """API Key 撤销结果。"""

    status: bool = Field(..., description="是否撤销成功")


# ── Webhook ──

_WEBHOOK_EVENT_PATTERN = re.compile(r"^[A-Za-z0-9_.*-]+$")


def _validate_webhook_url(value: str) -> str:
    url = value.strip()
    if not url:
        raise ValueError("Webhook URL 不能为空")
    if len(url) > 2048:
        raise ValueError("Webhook URL 长度不能超过 2048")
    if any(char.isspace() for char in url):
        raise ValueError("Webhook URL 不能包含空白字符")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Webhook URL 必须是合法的 http/https 地址")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Webhook URL 不能包含用户名或密码")
    return url


def _validate_webhook_events(value: list[str]) -> list[str]:
    cleaned: list[str] = []
    for event in value:
        event = event.strip()
        if not event or len(event) > 128:
            raise ValueError("webhook 事件名称长度必须为 1-128")
        if _WEBHOOK_EVENT_PATTERN.fullmatch(event) is None:
            raise ValueError("webhook 事件名称只能包含字母、数字、下划线、点、连字符与星号")
        if event not in cleaned:
            cleaned.append(event)
    if not cleaned:
        raise ValueError("至少需要订阅一个事件")
    return cleaned


def _validate_webhook_secret(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    value = value.strip()
    if len(value) < 8 or len(value) > 128:
        raise ValueError("Webhook 签名密钥长度必须为 8-128")
    if any(char.isspace() for char in value):
        raise ValueError("Webhook 签名密钥不能包含空白字符")
    return value


class WebhookCreateModel(BaseModel):
    """创建 Webhook 订阅请求。"""

    name: str = Field(..., min_length=1, max_length=64, description="Webhook 名称")
    description: Optional[str] = Field(None, max_length=255, description="Webhook 备注说明")
    url: str = Field(..., max_length=2048, description="回调地址，仅支持 http/https")
    events: list[str] = Field(
        ...,
        min_length=1,
        description="订阅事件列表，支持 *（全部）与 message.* 通配模式",
    )
    secret: Optional[str] = Field(
        None,
        min_length=8,
        max_length=128,
        description="签名密钥；不传时自动生成，仅在创建响应中返回",
    )
    is_active: bool = Field(True, description="是否启用")

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("Webhook 名称不能为空")
        return value

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: str) -> str:
        return _validate_webhook_url(value)

    @field_validator("events")
    @classmethod
    def validate_events(cls, value: list[str]) -> list[str]:
        return _validate_webhook_events(value)

    @field_validator("secret")
    @classmethod
    def validate_secret(cls, value: Optional[str]) -> Optional[str]:
        return _validate_webhook_secret(value)


class WebhookUpdateModel(BaseModel):
    """更新 Webhook 订阅请求，未传字段保持不变。"""

    name: Optional[str] = Field(None, min_length=1, max_length=64, description="Webhook 名称")
    description: Optional[str] = Field(None, max_length=255, description="Webhook 备注说明，可传 null 清空")
    url: Optional[str] = Field(None, max_length=2048, description="回调地址，仅支持 http/https")
    events: Optional[list[str]] = Field(None, min_length=1, description="订阅事件列表")
    is_active: Optional[bool] = Field(None, description="是否启用")

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("Webhook 名称不能为空")
        return value

    @field_validator("url")
    @classmethod
    def validate_url(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_webhook_url(value)

    @field_validator("events")
    @classmethod
    def validate_events(cls, value: Optional[list[str]]) -> Optional[list[str]]:
        if value is None:
            return None
        return _validate_webhook_events(value)

    @model_validator(mode="after")
    def validate_updates(self) -> "WebhookUpdateModel":
        if not self.model_fields_set:
            raise ValueError("至少提供一个需要更新的字段")
        for field_name in ("name", "url", "events", "is_active"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"{field_name} 不能为 null")
        return self


class WebhookData(BaseModel):
    """Webhook 订阅元信息（不包含签名密钥）。"""

    id: int = Field(..., description="Webhook 记录 ID")
    name: str = Field(..., description="Webhook 名称")
    description: Optional[str] = Field(None, description="Webhook 备注说明")
    owner_id: str = Field(..., description="归属账户标识")
    url: str = Field(..., description="回调地址")
    events: list[str] = Field(..., description="订阅事件列表")
    is_active: bool = Field(..., description="是否启用")
    created_at: int = Field(..., description="创建时间（Unix 时间戳，秒）")
    updated_at: int = Field(..., description="最近更新时间（Unix 时间戳，秒）")


class WebhookCreatedData(WebhookData):
    """创建 Webhook 结果，签名密钥仅在此处返回一次。"""

    secret: str = Field(..., description="Webhook 签名密钥，仅在创建时返回")


class WebhookSecretData(BaseModel):
    """Webhook 签名密钥（仅创建或轮换时返回）。"""

    webhook_id: int = Field(..., description="Webhook 记录 ID")
    secret: str = Field(..., description="新的签名密钥")


class WebhookDeleteData(BaseModel):
    """Webhook 删除结果。"""

    status: bool = Field(..., description="是否删除成功")


class WebhookDeliveryData(BaseModel):
    """Webhook 投递记录。"""

    id: int = Field(..., description="投递记录 ID")
    webhook_id: int = Field(..., description="Webhook 记录 ID")
    event: str = Field(..., description="投递事件名称")
    payload: Any = Field(None, description="投递事件数据（JSON）")
    status: str = Field(..., description="投递状态：pending / success / failed")
    attempts: int = Field(..., description="实际尝试次数")
    response_code: Optional[int] = Field(None, description="接收方 HTTP 状态码")
    error: Optional[str] = Field(None, description="失败原因")
    created_at: int = Field(..., description="创建时间（Unix 时间戳，秒）")
    completed_at: Optional[int] = Field(None, description="完成时间（Unix 时间戳，秒）")


class WebhookTestData(BaseModel):
    """发送测试事件的结果。"""

    status: bool = Field(..., description="测试事件是否投递成功")
    delivery: WebhookDeliveryData = Field(..., description="本次投递记录")


class WebhookDispatchData(BaseModel):
    """事件分发结果汇总。"""

    event: str = Field(..., description="分发的事件名称")
    total: int = Field(..., description="匹配到的 Webhook 数量")
    success: int = Field(..., description="投递成功的数量")
    failed: int = Field(..., description="投递失败的数量")
    deliveries: list[WebhookDeliveryData] = Field(..., description="各 Webhook 的投递记录")


# 响应别名（Envelope[Xxx]）
SidResponse = Envelope[SidData]
SsoCallbackResponse = Envelope[SsoTokenData]
SsoRefreshResponse = Envelope[SsoRefreshData]
LogoutResponse = Envelope[LogoutData]
ApiKeyCreateResponse = Envelope[ApiKeyCreatedData]
ApiKeyInfoResponse = Envelope[ApiKeyData]
ApiKeyListResponse = Envelope[list[ApiKeyData]]
ApiKeyRevokeResponse = Envelope[ApiKeyRevokeData]
WebhookCreateResponse = Envelope[WebhookCreatedData]
WebhookInfoResponse = Envelope[WebhookData]
WebhookListResponse = Envelope[list[WebhookData]]
WebhookUpdateResponse = Envelope[WebhookData]
WebhookDeleteResponse = Envelope[WebhookDeleteData]
WebhookRotateSecretResponse = Envelope[WebhookSecretData]
WebhookDeliveryListResponse = Envelope[list[WebhookDeliveryData]]
WebhookTestResponse = Envelope[WebhookTestData]
WebhookDispatchResponse = Envelope[WebhookDispatchData]


__all__ = [
    "AccessModel",
    "ApiErrorDetail",
    "ApiErrorResponse",
    "ApiKeyCreateModel",
    "ApiKeyCreateResponse",
    "ApiKeyCreatedData",
    "ApiKeyData",
    "ApiKeyInfoResponse",
    "ApiKeyListResponse",
    "ApiKeyRevokeData",
    "ApiKeyRevokeResponse",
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
    "WebhookCreateModel",
    "WebhookCreateResponse",
    "WebhookCreatedData",
    "WebhookData",
    "WebhookDeleteData",
    "WebhookDeleteResponse",
    "WebhookDeliveryData",
    "WebhookDeliveryListResponse",
    "WebhookDispatchData",
    "WebhookDispatchResponse",
    "WebhookInfoResponse",
    "WebhookListResponse",
    "WebhookRotateSecretResponse",
    "WebhookSecretData",
    "WebhookTestData",
    "WebhookTestResponse",
    "WebhookUpdateModel",
    "WebhookUpdateResponse",
]
