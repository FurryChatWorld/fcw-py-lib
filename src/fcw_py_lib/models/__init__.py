"""跨层复用的通用数据模型包。

目录约定：
- 每个业务模块一个同名文件（sso.py / apikey.py / webhook.py），
  存放该模块的请求模型；
- OpenAPI 文档用的响应模型与 Envelope 响应别名统一放在 docs/ 下，按模块分文件；
- 模型通用约束（常量、校验函数）集中在 _config.py；
- 通用响应包与统一错误模型放在 common.py。

业务代码继续从 fcw_py_lib.models 导入，本文件统一再导出全部公开名称。
"""

from .apikey import ApiKeyCreateModel
from .common import ApiErrorDetail, ApiErrorResponse, Envelope, ErrorTraceData
from .docs import (
    ApiKeyCreateResponse,
    ApiKeyCreatedData,
    ApiKeyData,
    ApiKeyInfoResponse,
    ApiKeyListResponse,
    ApiKeyRevokeData,
    ApiKeyRevokeResponse,
    LogoutData,
    LogoutResponse,
    SidData,
    SidResponse,
    SsoCallbackResponse,
    SsoRefreshData,
    SsoRefreshResponse,
    SsoTokenData,
    WebhookCreateResponse,
    WebhookCreatedData,
    WebhookData,
    WebhookDeleteData,
    WebhookDeleteResponse,
    WebhookDeliveryData,
    WebhookDeliveryListResponse,
    WebhookDispatchData,
    WebhookDispatchResponse,
    WebhookInfoResponse,
    WebhookListResponse,
    WebhookRotateSecretResponse,
    WebhookSecretData,
    WebhookTestData,
    WebhookTestResponse,
    WebhookUpdateResponse,
)
from .sso import AccessModel, GetTokenModel
from .webhook import WebhookCreateModel, WebhookUpdateModel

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
