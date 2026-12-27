from typing import Callable, Optional

from fastapi import APIRouter, Depends, Query

from ..api_doc_responses import AUTH_ERRORS, INTERNAL_ERROR
from ..api_response import ApiResponse
from ..models import (
    ApiErrorResponse,
    WebhookCreateModel,
    WebhookCreateResponse,
    WebhookDeleteResponse,
    WebhookDeliveryListResponse,
    WebhookInfoResponse,
    WebhookListResponse,
    WebhookRotateSecretResponse,
    WebhookTestResponse,
    WebhookUpdateModel,
    WebhookUpdateResponse,
)
from ._services import webhook_service
from .apikey import get_current_account, get_current_admin_account

response = ApiResponse
NOT_FOUND_DESCRIPTION = "Webhook 不存在或不属于当前账户（Webhook.NotFound / Token.Verify.NotFound）"


def create_webhook_router(
    owner_dependency: Callable = get_current_admin_account,
    prefix: str = "/api/v1",
    tags: Optional[list[str]] = None,
) -> APIRouter:
    """创建 Webhook 管理路由。

    管理接口默认要求管理员登录态：本地 access_token（Cookie / Bearer）对应的
    账号须在 ``ADMIN_PERMISSION_LIST`` 中，非管理员返回 403 ``API.Access.Denied``。
    其他项目可通过 ``owner_dependency`` 注入自己的管理员账户解析函数。
    """
    router = APIRouter(prefix=prefix, tags=tags or ["webhook"])

    @router.post(
        "/webhook",
        summary="创建 Webhook",
        description=(
            "为当前账户创建 Webhook 订阅，支持事件通配符（`*`、`message.*`）。\n\n"
            "行为细节：\n"
            "- `secret` 不传时自动生成（`whsec_` 前缀），仅在本次响应中返回\n"
            "- 回调地址仅支持 http/https，不允许包含用户名或密码\n"
            "- 投递请求使用 `X-FCW-Signature`（HMAC-SHA256）签名\n\n"
            "返回 data：Webhook 元信息 + 仅返回一次的 `secret`。\n\n"
            "**业务错误码**：`Webhook.Create.Error`(400)、"
            "`Token.Verify.*`(401/404)、`API.Access.Denied`(403)、"
            "`Internal Server Error`(500)"
        ),
        response_model=WebhookCreateResponse,
        responses={
            400: {"model": ApiErrorResponse, "description": "创建 Webhook 失败（Webhook.Create.Error）"},
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def create_webhook(data: WebhookCreateModel, account: str = Depends(owner_dependency)):
        return webhook_service.create_webhook_service(account=account, data=data)

    @router.get(
        "/webhook",
        summary="获取 Webhook 列表",
        description=(
            "列出当前账户下的全部 Webhook 订阅元信息，不返回签名密钥。\n\n"
            "返回 data：Webhook 元信息数组。\n\n"
            "**业务错误码**：`Token.Verify.*`(401/404)、`API.Access.Denied`(403)、"
            "`Internal Server Error`(500)"
        ),
        response_model=WebhookListResponse,
        responses={
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def list_webhooks(account: str = Depends(owner_dependency)):
        return webhook_service.list_webhooks_service(account=account)

    @router.get(
        "/webhook/{webhook_id}",
        summary="获取单个 Webhook",
        description=(
            "查询当前账户下指定的 Webhook 订阅元信息，不返回签名密钥。\n\n"
            "返回 data：Webhook 元信息。\n\n"
            "**业务错误码**：`Webhook.NotFound`(404)、`Token.Verify.*`(401/404)、"
            "`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=WebhookInfoResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": NOT_FOUND_DESCRIPTION,
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def get_webhook(webhook_id: int, account: str = Depends(owner_dependency)):
        return webhook_service.get_webhook_service(account=account, webhook_id=webhook_id)

    @router.patch(
        "/webhook/{webhook_id}",
        summary="更新 Webhook",
        description=(
            "更新当前账户下指定 Webhook 的名称、备注、回调地址、订阅事件或启用状态，"
            "未传字段保持不变。\n\n"
            "返回 data：更新后的 Webhook 元信息（不含签名密钥）。\n\n"
            "**业务错误码**：`Webhook.NotFound`(404)、`Webhook.Update.Error`(500)、"
            "`Token.Verify.*`(401/404)、`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=WebhookUpdateResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": NOT_FOUND_DESCRIPTION,
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def update_webhook(
        webhook_id: int,
        data: WebhookUpdateModel,
        account: str = Depends(owner_dependency),
    ):
        return webhook_service.update_webhook_service(account=account, webhook_id=webhook_id, data=data)

    @router.delete(
        "/webhook/{webhook_id}",
        summary="删除 Webhook",
        description=(
            "删除当前账户下指定的 Webhook 及其投递记录。\n\n"
            "返回 data：`status`（是否删除成功）。\n\n"
            "**业务错误码**：`Webhook.NotFound`(404)、`Token.Verify.*`(401/404)、"
            "`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=WebhookDeleteResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": NOT_FOUND_DESCRIPTION,
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def delete_webhook(webhook_id: int, account: str = Depends(owner_dependency)):
        return webhook_service.delete_webhook_service(account=account, webhook_id=webhook_id)

    @router.post(
        "/webhook/{webhook_id}/secret/rotate",
        summary="轮换 Webhook 签名密钥",
        description=(
            "为当前账户下指定的 Webhook 生成新的签名密钥，旧密钥立即失效，"
            "新密钥仅在本次响应返回。\n\n"
            "返回 data：`webhook_id` 与新的 `secret`。\n\n"
            "**业务错误码**：`Webhook.NotFound`(404)、`Token.Verify.*`(401/404)、"
            "`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=WebhookRotateSecretResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": NOT_FOUND_DESCRIPTION,
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def rotate_webhook_secret(webhook_id: int, account: str = Depends(owner_dependency)):
        return webhook_service.rotate_secret_service(account=account, webhook_id=webhook_id)

    @router.get(
        "/webhook/{webhook_id}/deliveries",
        summary="获取 Webhook 投递记录",
        description=(
            "按时间倒序返回当前账户下指定 Webhook 的最近投递记录。\n\n"
            "返回 data：投递记录数组。\n\n"
            "**业务错误码**：`Webhook.NotFound`(404)、`Token.Verify.*`(401/404)、"
            "`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=WebhookDeliveryListResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": NOT_FOUND_DESCRIPTION,
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def list_webhook_deliveries(
        webhook_id: int,
        limit: int = Query(50, ge=1, le=200, description="返回的最大记录数"),
        account: str = Depends(owner_dependency),
    ):
        return webhook_service.list_deliveries_service(account=account, webhook_id=webhook_id, limit=limit)

    @router.post(
        "/webhook/{webhook_id}/test",
        summary="发送 Webhook 测试事件",
        description=(
            "向当前账户下指定的 Webhook 发送一条 `webhook.test` 事件，"
            "并记录本次投递结果；即使投递失败，接口本身仍返回 200 与 `status=false`。\n\n"
            "返回 data：`status`（是否投递成功）与本次 `delivery` 投递记录。\n\n"
            "**业务错误码**：`Webhook.NotFound`(404)、`Webhook.Test.Error`(500)、"
            "`Token.Verify.*`(401/404)、`API.Access.Denied`(403)、`Internal Server Error`(500)"
        ),
        response_model=WebhookTestResponse,
        responses={
            404: {
                "model": ApiErrorResponse,
                "description": NOT_FOUND_DESCRIPTION,
            },
            **AUTH_ERRORS,
            **INTERNAL_ERROR,
        },
    )
    async def test_webhook(webhook_id: int, account: str = Depends(owner_dependency)):
        return await webhook_service.test_webhook_service(account=account, webhook_id=webhook_id)

    return router


router = create_webhook_router()

__all__ = [
    "create_webhook_router",
    "router",
]
