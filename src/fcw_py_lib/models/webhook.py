"""Webhook 模块请求模型。"""

from typing import Optional

from pydantic import BaseModel, Field, field_validator, model_validator

from ._config import _validate_webhook_events, _validate_webhook_secret, _validate_webhook_url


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
