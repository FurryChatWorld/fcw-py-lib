from typing import Callable, Iterable, Optional

import loguru
from fastapi import APIRouter, Depends, Request, status

from .. import settings
from ..api_doc_responses import AUTH_ERRORS, INTERNAL_ERROR
from ..api_response import ApiResponse
from ..models import (
    ApiErrorResponse,
    ApiKeyCreateModel,
    ApiKeyCreateResponse,
    ApiKeyInfoResponse,
    ApiKeyListResponse,
    ApiKeyRevokeResponse,
)
from ..settings import ACCESS_TOKEN_COOKIE
from ._services import api_key_service, jwt_service

response = ApiResponse


def get_current_account(request: Request) -> str:
    """管理接口默认账户解析：复用本地 access_token（Cookie 或 Bearer）校验。"""
    token = ""
    authorization = (request.headers.get("authorization") or "").strip()
    if authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not token:
        token = request.cookies.get(ACCESS_TOKEN_COOKIE) or ""

    if not token:
        return response.error(
            "Token.Verify.ErrorAccount",
            "Token 验证失败",
            code=status.HTTP_401_UNAUTHORIZED,
            data={"status": False},
        )

    result = jwt_service.verify_token_service(token)
    account = (getattr(result, "data", None) or {}).get("account")
    if not account:
        return response.error(
            "Token.Verify.ErrorAccount",
            "Token 验证失败",
            code=status.HTTP_401_UNAUTHORIZED,
            data={"status": False},
        )
    return account


def get_current_admin_account(request: Request) -> str:
    """管理接口默认账户解析：校验本地 access_token，且账号须在 ADMIN_PERMISSION_LIST 中。"""
    account = get_current_account(request)
    if account not in settings.ADMIN_PERMISSION_LIST:
        loguru.logger.warning(f"[get_current_admin_account] 非管理员访问管理接口: account={account}")
        return response.error(
            "API.Access.Denied",
            "无权访问此接口",
            code=status.HTTP_403_FORBIDDEN,
            data={"status": False},
        )
    return account


def _extract_api_key(request: Request, header_name: str) -> Optional[str]:
    raw = request.headers.get(header_name)
    if header_name.lower() == "authorization":
        if not raw:
            return None
        scheme, _, credentials = raw.strip().partition(" ")
        if scheme.lower() != "bearer" or not credentials.strip():
            return None
        return credentials.strip()

    if raw:
        return raw.strip()

    authorization = (request.headers.get("authorization") or "").strip()
    if authorization.lower().startswith("bearer "):
        return authorization[7:].strip()
    return None


def create_api_key_dependency(
    required_scopes: Optional[Iterable[str]] = None,
    header_name: str = "X-API-Key",
) -> Callable:
    """生成 FastAPI 鉴权依赖。

    默认读取 ``X-API-Key``，并兼容 ``Authorization: Bearer <key>``。
    校验通过后返回通用身份信息：``key_id / owner_id / name / scopes / expires_at``。
    """

    def dependency(request: Request):
        raw_key = _extract_api_key(request, header_name)
        scopes = [required_scopes] if isinstance(required_scopes, str) else list(required_scopes or [])
        result = api_key_service.verify_key_service(raw_key, required_scopes=scopes or None)
        return getattr(result, "data", None) or {}

    return dependency


def create_apikey_router(
    owner_dependency: Callable = get_current_admin_account,
    prefix: str = "/api/v1",
    tags: Optional[list[str]] = None,
) -> APIRouter:
    """创建 API Key 管理路由。

    管理接口默认要求管理员登录态：本地 access_token（Cookie / Bearer）对应的
    账号须在 ``ADMIN_PERMISSION_LIST`` 中，非管理员返回 403 ``API.Access.Denied``。
    其他项目可通过 ``owner_dependency`` 注入自己的管理员账户解析函数。
    """
    router = APIRouter(prefix=prefix, tags=tags or ["apikey"])

    @router.post(
        "/apikey",
        summary="创建 API Key",
        description=(
            "为当前账户创建 API Key，完整明文 `key` 仅在本次响应中返回一次，格式为 "
            "`fcw-{应用名}-ak-{随机字符串}`。\n\n"
            "行为细节：\n"
            "- 数据库只保存 Key 哈希，不保存明文\n"
            "- 应用名默认取规范化后的 `CLIENT_ID`，也可通过 `API_KEY_APP_NAME` 配置\n"
            "- 支持 `scopes` 权限范围与可选 `expires_in` 过期时长（秒）\n"
            "- 仅需在请求体中传 `name`，`description` / `scopes` / `expires_in` 可选\n\n"
            "返回 data：API Key 元信息 + 仅返回一次的完整 `key`。\n\n"
            "**业务错误码**：`ApiKey.Create.Error`(400)、"
            "`Token.Verify.*`(401/404)、`API.Access.Denied`(403)、"
            "`Internal Server Error`(500)"
        ),
        response_model=ApiKeyCreateResponse,
        responses={
            400: {"model": ApiErrorResponse, "description": "API Key 创建失败（ApiKey.Create.Error）"},
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def create_api_key(data: ApiKeyCreateModel, account: str = Depends(owner_dependency)):
        return api_key_service.create_key_service(account=account, data=data)

    @router.get(
        "/apikey",
        summary="获取 API Key 列表",
        description=(
            "列出当前账户下的全部 API Key 元信息，不返回明文 key。\n\n"
            "返回 data：API Key 元信息数组。\n\n"
            "**业务错误码**：`Token.Verify.*`(401/404)、`API.Access.Denied`(403)、"
            "`Internal Server Error`(500)"
        ),
        response_model=ApiKeyListResponse,
        responses={
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def list_api_keys(account: str = Depends(owner_dependency)):
        return api_key_service.list_keys_service(account=account)

    @router.get(
        "/apikey/{key_id}",
        summary="获取单个 API Key 元信息",
        description=(
            "查询当前账户下指定的 API Key 元信息，不返回明文 key。\n\n"
            "返回 data：API Key 元信息。\n\n"
            "**业务错误码**：`ApiKey.NotFound`(404)、`Token.Verify.*`(401/404)、"
            "`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=ApiKeyInfoResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": "API Key 不存在或不属于当前账户（ApiKey.NotFound / Token.Verify.NotFound）",
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def get_api_key(key_id: int, account: str = Depends(owner_dependency)):
        return api_key_service.get_key_service(account=account, key_id=key_id)

    @router.post(
        "/apikey/{key_id}/revoke",
        summary="撤销 API Key",
        description=(
            "撤销当前账户下指定的 API Key，撤销后该 Key 不再通过鉴权。\n\n"
            "返回 data：`status`（是否撤销成功）。\n\n"
            "**业务错误码**：`ApiKey.NotFound`(404)、`Token.Verify.*`(401/404)、"
            "`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=ApiKeyRevokeResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": "API Key 不存在或不属于当前账户（ApiKey.NotFound / Token.Verify.NotFound）",
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def revoke_api_key(key_id: int, account: str = Depends(owner_dependency)):
        return api_key_service.revoke_key_service(account=account, key_id=key_id)

    return router


router = create_apikey_router()
require_api_key = create_api_key_dependency()

__all__ = [
    "create_api_key_dependency",
    "create_apikey_router",
    "get_current_account",
    "get_current_admin_account",
    "require_api_key",
    "router",
]
