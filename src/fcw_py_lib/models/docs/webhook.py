"""Webhook 模块响应模型与 Envelope 响应别名。"""

from typing import Any, Optional

from pydantic import BaseModel, Field

from ..common import Envelope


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


# ── 响应别名（Envelope[Xxx]） ──

WebhookCreateResponse = Envelope[WebhookCreatedData]
WebhookInfoResponse = Envelope[WebhookData]
WebhookListResponse = Envelope[list[WebhookData]]
WebhookUpdateResponse = Envelope[WebhookData]
WebhookDeleteResponse = Envelope[WebhookDeleteData]
WebhookRotateSecretResponse = Envelope[WebhookSecretData]
WebhookDeliveryListResponse = Envelope[list[WebhookDeliveryData]]
WebhookTestResponse = Envelope[WebhookTestData]
WebhookDispatchResponse = Envelope[WebhookDispatchData]
