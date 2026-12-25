"""API Key 模块请求模型。"""

from typing import Optional

from pydantic import BaseModel, Field, field_validator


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
