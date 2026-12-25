"""SSO 模块响应模型与 Envelope 响应别名。"""

from typing import Optional

from pydantic import BaseModel, ConfigDict, Field

from ..common import Envelope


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


# ── 响应别名（Envelope[Xxx]） ──

SidResponse = Envelope[SidData]
SsoCallbackResponse = Envelope[SsoTokenData]
SsoRefreshResponse = Envelope[SsoRefreshData]
LogoutResponse = Envelope[LogoutData]
