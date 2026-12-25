"""SSO 模块请求模型（本地令牌记录、OIDC 授权码兑换）。"""

from typing import Optional

from pydantic import BaseModel, Field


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
