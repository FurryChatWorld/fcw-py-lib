"""应用/路由共享的服务单例。

保持与原 ``lib/api/_services.py`` 一致：应用只需导入这里的单例，
即可复用同一份 JWT / SSO / OIDC 客户端实例。
"""

from ..service.apikey import ApiKeyService
from ..service.jwt import JWTService
from ..service.oidc import oidc_service
from ..service.sso import SsoService
from ..service.webhook import WebhookService

jwt_service = JWTService()
sso_service = SsoService()
api_key_service = ApiKeyService()
webhook_service = WebhookService()

__all__ = ["api_key_service", "jwt_service", "oidc_service", "sso_service", "webhook_service"]
