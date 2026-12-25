"""API Key 模块响应模型与 Envelope 响应别名。"""

from typing import Optional

from pydantic import BaseModel, Field

from ..common import Envelope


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


# ── 响应别名（Envelope[Xxx]） ──

ApiKeyCreateResponse = Envelope[ApiKeyCreatedData]
ApiKeyInfoResponse = Envelope[ApiKeyData]
ApiKeyListResponse = Envelope[list[ApiKeyData]]
ApiKeyRevokeResponse = Envelope[ApiKeyRevokeData]
