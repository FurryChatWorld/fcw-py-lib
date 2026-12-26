import inspect
import time
from typing import Awaitable, Callable, Optional
from urllib.parse import urlparse

import loguru
from fastapi import HTTPException, Request
from fastapi import status
from fastapi.responses import JSONResponse

from ..database.access import DBAccess
from ..database.oidc import DBOIDCState
from ..models import AccessModel
from ..api_response import ApiResponse
from ..database.config import get_session
from .oidc import OIDCClientError, oidc_service
from ..validators import Desensitization, Tools
from ..settings import (
    ACCESS_TOKEN_COOKIE,
    ALLOW_ORIGINS,
    COOKIE_SECURE,
    ENVIRONMENT,
    OAUTH_REDIRECT_COOKIE,
    OAUTH_STATE_COOKIE,
    REDIRECT_URL,
    REFRESH_TOKEN_COOKIE,
    ROOT_DOMAIN,
)

response = ApiResponse

AccountResolver = Callable[[str, dict], str | Awaitable[str]]


def _use_secure_cookie() -> bool:
    """
    cookie 是否启用 Secure 标志。
    优先读取 COOKIE_SECURE 环境变量显式控制；
    未设置或为空字符串/空白时，非 dev/development/local 环境默认 True。
    """
    override = COOKIE_SECURE
    if override is not None:
        text = str(override).strip().lower()
        if text:
            return text in ("true", "1", "yes")
    return ENVIRONMENT not in ("dev", "development", "local")


def _cookie_domain() -> str | None:
    """生产环境返回 ROOT_DOMAIN，开发环境返回 None（让浏览器自动处理）。"""
    return (ROOT_DOMAIN or None) if _use_secure_cookie() else None


def _request_origin(request: Request | None) -> str | None:
    """从 /sid 请求中解析调用方前端 Origin，且必须命中 CORS 白名单。"""
    if request is None:
        return None

    origin = (request.headers.get("origin") or "").strip().rstrip("/")
    if origin in ALLOW_ORIGINS:
        return origin

    referer = (request.headers.get("referer") or "").strip()
    if referer:
        parsed = urlparse(referer)
        candidate = f"{parsed.scheme}://{parsed.netloc}"
        if candidate in ALLOW_ORIGINS:
            return candidate

    return None


def _callback_url_for_origin(origin: str | None) -> str | None:
    if not origin:
        return None
    return f"{origin}/callback"


def _is_allowed_callback_url(url: str | None) -> bool:
    if not url:
        return False
    parsed = urlparse(url)
    if parsed.path.rstrip("/") != "/callback":
        return False
    origin = f"{parsed.scheme}://{parsed.netloc}"
    return origin in ALLOW_ORIGINS


class SsoService:
    """SSO 会话编排服务。

    ``account_resolver`` 可选，用于替换默认账户解析逻辑（如优先读取 userinfo
    的 ``account`` 字段或异步调用 introspection）；支持同步或异步回调，签名
    为 ``(access_token, claims) -> str``。
    """

    def __init__(self, account_resolver: Optional[AccountResolver] = None):
        self.account_resolver = account_resolver

    async def get_sid_service(self, request: Request | None = None):
        """
        发起标准 OIDC 授权请求，返回 SSO 登录页的 sid 短链参数
        """
        try:
            db_oidc = DBOIDCState()
            db_oidc_next = get_session()

            db_oidc.delete_expired_state_sql(db_oidc_next, int(time.time()) - 10 * 60)

            state = Tools.generate_bit_key(12)
            nonce = Tools.generate_bit_key(32)
            code_verifier = oidc_service.create_code_verifier()

            created = db_oidc.create_state_sql(db_oidc_next, state=state, nonce=nonce, code_verifier=code_verifier)

            if created.get("code") != 200:
                return response.error(
                    "SSO.GetSid.Error",
                    "state 创建失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            try:
                sid = await oidc_service.start_authorization(
                    state=state,
                    nonce=nonce,
                    code_verifier=code_verifier,
                )
            except OIDCClientError as e:
                loguru.logger.warning(f"[SsoService] get_sid_service - OIDC 授权失败: {e}")
                db_oidc.delete_state_sql(db_oidc_next, state)
                return response.error(
                    "SSO.GetSid.Error",
                    "sid 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )
            except Exception as e:
                loguru.logger.exception(f"[SsoService] get_sid_service - 异常: {e}")
                db_oidc.delete_state_sql(db_oidc_next, state)
                return response.error(
                    "SSO.GetSid.Error",
                    "sid 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            response_data = JSONResponse(
                content=response.success("获取登录Session成功", {"sid": sid}).model_dump()
            )

            # /sid 可能由前端域名发起（如 latestversion.backend.* 或 api.*），而
            # OIDC 回调固定打到 CALLBACK_URL。把 state/redirect Cookie 绑定到
            # ROOT_DOMAIN，保证不同子域之间都能携带，避免 state 不一致。
            response_data.set_cookie(
                key=OAUTH_STATE_COOKIE,
                value=state,
                httponly=True,
                secure=_use_secure_cookie(),
                samesite="lax",
                max_age=10 * 60,
                domain=_cookie_domain(),
            )

            redirect_url = _callback_url_for_origin(_request_origin(request))
            if redirect_url:
                response_data.set_cookie(
                    key=OAUTH_REDIRECT_COOKIE,
                    value=redirect_url,
                    httponly=True,
                    secure=_use_secure_cookie(),
                    samesite="lax",
                    max_age=10 * 60,
                    domain=_cookie_domain(),
                )

            return response_data

        except HTTPException:
            raise
        except Exception as e:
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    async def get_token_service(self, state: str, code: str, request: Request):
        """
        使用标准 OIDC 授权码换取 token，并存储 token 到 access 表
        """
        try:
            cookie_state = request.cookies.get(OAUTH_STATE_COOKIE)
            if not cookie_state or cookie_state != state:
                return response.error(
                    "SSO.GetToken.Error",
                    "state 不一致",
                    code=status.HTTP_400_BAD_REQUEST
                )

            db_oidc = DBOIDCState()
            db_oidc_next = get_session()

            state_value = db_oidc.query_state_sql(db_oidc_next, state)

            if state_value.get("code") != 200:
                return response.error(
                    "SSO.GetToken.Error",
                    "state 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            nonce = state_value["data"]["nonce"]
            code_verifier = state_value["data"]["code_verifier"]

            try:
                token_data = await oidc_service.exchange_code(code=code, code_verifier=code_verifier)
            except OIDCClientError as e:
                loguru.logger.warning(f"[SsoService] get_token_service - 授权码兑换失败: {e}")
                return response.error(
                    "SSO.GetToken.Error",
                    "token 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )
            except Exception as e:
                loguru.logger.exception(f"[SsoService] get_token_service - 异常: {e}")
                return response.error(
                    "SSO.GetToken.Error",
                    "token 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            access_token = token_data.get("access_token")
            refresh_token = token_data.get("refresh_token")

            if not access_token or not refresh_token:
                return response.error(
                    "SSO.GetToken.Error",
                    "token 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            try:
                claims = await oidc_service.verify_id_token(
                    token_data.get("id_token"),
                    access_token=access_token,
                    nonce=nonce,
                )
            except OIDCClientError as e:
                loguru.logger.warning(f"[SsoService] get_token_service - id_token 验证失败: {e}")
                return response.error(
                    "SSO.GetToken.Error",
                    "id_token 验证失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            try:
                account = await self._resolve_account(access_token, claims)
            except OIDCClientError as e:
                loguru.logger.warning(f"[SsoService] get_token_service - 账户解析失败: {e}")
                return response.error(
                    "SSO.GetToken.Error",
                    "账户解析失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            db_access = DBAccess()
            db_access_next = get_session()

            create = db_access.create_access_sql(db_access_next, AccessModel(
                    account=account,
                    access_token=access_token,
                    refresh_token=refresh_token,
                    expired=int(time.time()) + int(token_data.get("expires_in") or 900),
                )
            )

            if create.get("code") != 200:
                return response.error(
                    "SSO.GetToken.Error",
                    "token 创建失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            db_oidc.delete_state_sql(db_oidc_next, state)

            redirect_url = request.cookies.get(OAUTH_REDIRECT_COOKIE)
            if not _is_allowed_callback_url(redirect_url):
                redirect_url = REDIRECT_URL

            response_data = token_data.copy()
            response_data["redirect_url"] = redirect_url if redirect_url else None
            response_data.pop("refresh_token", None)
            response_data.pop("id_token", None)

            response_obj = JSONResponse(
                content=response.success("获取访问令牌成功", response_data).model_dump()
            )

            response_obj.set_cookie(
                key=REFRESH_TOKEN_COOKIE,
                value=refresh_token,
                httponly=True,
                secure=_use_secure_cookie(),
                samesite="lax",
                max_age=24 * 3600,
                domain=_cookie_domain(),
            )

            response_obj.set_cookie(
                key=ACCESS_TOKEN_COOKIE,
                value=access_token,
                httponly=False,
                secure=_use_secure_cookie(),
                samesite="lax",
                max_age=15 * 60,
                domain=_cookie_domain(),
            )

            response_obj.delete_cookie(
                key=OAUTH_STATE_COOKIE, path="/", domain=_cookie_domain()
            )
            response_obj.delete_cookie(
                key=OAUTH_REDIRECT_COOKIE, path="/", domain=_cookie_domain()
            )

            return response_obj

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[SsoService] get_token_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    async def _resolve_account(self, access_token: str, claims: dict) -> str:
        """
        通过 userinfo 获取账户名，失败时回退 introspection。

        若构造时传入 ``account_resolver``，则优先使用该回调（兼容同步与异步实现）。
        """
        resolver = getattr(self, "account_resolver", None)
        if resolver is not None:
            account = resolver(access_token, claims)
            if inspect.isawaitable(account):
                account = await account
            return account

        sub = claims.get("sub")
        account = None

        try:
            userinfo = await oidc_service.get_userinfo(access_token)
        except Exception as e:
            loguru.logger.warning(f"[SsoService] _resolve_account - userinfo 调用失败, 尝试 introspection: {e}")
            userinfo = None

        if userinfo is not None:
            if userinfo.get("sub") and sub and userinfo["sub"] != sub:
                raise OIDCClientError("userinfo sub 与 id_token 不一致")
            account = userinfo.get("preferred_username")

        if not account:
            try:
                info = oidc_service.introspect_sync(access_token)
            except Exception as e:
                loguru.logger.warning(f"[SsoService] _resolve_account - introspection 失败: {e}")
                raise OIDCClientError("账户解析失败")

            if not info.get("active"):
                raise OIDCClientError("访问令牌无效")
            if info.get("sub") and sub and info["sub"] != sub:
                raise OIDCClientError("introspection sub 与 id_token 不一致")
            account = info.get("account")

        if not account:
            raise OIDCClientError("无法解析账户信息")

        loguru.logger.info(f"[SsoService] _resolve_account - 账户解析成功: {Desensitization.account(account)}")
        return account

    async def get_token_refresh_service(self, refresh_token: str):
        """
        使用标准 refresh_token 流程刷新 token，并更新 access 表
        """
        try:
            db_access = DBAccess()
            db_access_next = get_session()

            query = db_access.query_access_sql(db_access_next, refresh_token=refresh_token, is_revoked=False)

            if query.get("code") != 200:
                return response.error(
                    "SSO.GetToken.Error",
                    "token 获取失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            try:
                refresh = await oidc_service.refresh_access_token(refresh_token)
            except OIDCClientError as e:
                loguru.logger.warning(f"[SsoService] get_token_refresh_service - 刷新失败: {e}")
                return response.error(
                    "SSO.GetToken.Error",
                    "token 刷新失败",
                    code=status.HTTP_400_BAD_REQUEST
                )
            except Exception as e:
                loguru.logger.exception(f"[SsoService] get_token_refresh_service - 异常: {e}")
                return response.error(
                    "SSO.GetToken.Error",
                    "token 刷新失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            access_token = refresh.get("access_token")
            new_refresh_token = refresh.get("refresh_token")

            if not access_token or not new_refresh_token:
                return response.error(
                    "SSO.GetToken.Error",
                    "token 刷新失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            create = db_access.create_access_sql(db_access_next, AccessModel(
                    account=query["data"]["account"],
                    access_token=access_token,
                    refresh_token=new_refresh_token,
                    expired=int(time.time()) + int(refresh.get("expires_in") or 900),
                )
            )

            if create.get("code") != 200:
                return response.error(
                    "SSO.GetToken.Error",
                    "token 创建失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            revoke = db_access.revoke_access_sql(db_access_next, refresh_token=refresh_token)

            if revoke.get("code") != 200:
                return response.error(
                    "SSO.GetToken.Error",
                    "token 撤销失败",
                    code=status.HTTP_400_BAD_REQUEST
                )

            response_body = refresh.copy()
            response_body.pop("refresh_token", None)
            response_body.pop("id_token", None)

            response_value = JSONResponse(
                content=response.success("刷新访问令牌成功", response_body).model_dump()
            )

            response_value.set_cookie(
                key=REFRESH_TOKEN_COOKIE,
                value=new_refresh_token,
                httponly=True,
                secure=_use_secure_cookie(),
                samesite="lax",
                max_age=24 * 3600,
                domain=_cookie_domain(),
            )

            response_value.set_cookie(
                key=ACCESS_TOKEN_COOKIE,
                value=access_token,
                httponly=False,
                secure=_use_secure_cookie(),
                samesite="lax",
                max_age=15 * 60,
                domain=_cookie_domain(),
            )

            return response_value

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[SsoService] get_token_refresh_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR
            )

    async def logout_service(self, refresh_token: str, access_token: str):
        """
        登出账户：撤销标准 token 并清理本地记录
        """
        try:
            db_access = DBAccess()
            db_access_next = get_session()

            if not access_token and not refresh_token:
                return response.error(
                    "SSO.Logout.Error",
                    "登出失败, 缺少token",
                    code=status.HTTP_400_BAD_REQUEST
                )

            if not refresh_token:
                query = db_access.query_access_sql(db_access_next, access_token=access_token)

                if query.get('code') != 200:
                    return response.error(
                        "SSO.Logout.Error",
                        "登出失败, 无法查找refresh_token",
                        code=status.HTTP_400_BAD_REQUEST
                    )

                refresh_token = query["data"]["refresh_token"]

            if not access_token:
                query = db_access.query_access_sql(db_access_next, refresh_token=refresh_token)

                if query.get('code') != 200:
                    return response.error(
                        "SSO.Logout.Error",
                        "登出失败, 无法查找access_token",
                        code=status.HTTP_400_BAD_REQUEST
                    )

                access_token = query["data"]["access_token"]

            revoked = True
            for token, hint in ((access_token, "access_token"), (refresh_token, "refresh_token")):
                try:
                    revoked = await oidc_service.revoke(token, token_type_hint=hint) and revoked
                except Exception as e:
                    loguru.logger.warning(f"[SsoService] logout_service - token 撤销异常: {e}")
                    revoked = False

            revoke = db_access.revoke_access_sql(db_access_next, refresh_token=refresh_token)

            if revoke.get("code") != 200:
                return response.error(
                    "SSO.Logout.Error",
                    "登出失败",
                    code=status.HTTP_403_FORBIDDEN
                )

            api_response_obj = response.success(
                message="退出登陆成功",
                data={
                    "status": revoked
                    }
            )

            content_data = api_response_obj.model_dump()

            response_obj = JSONResponse(content=content_data)

            response_obj.delete_cookie(
                key=REFRESH_TOKEN_COOKIE,
                path="/",
                domain=_cookie_domain(),
            )
            response_obj.delete_cookie(
                key=ACCESS_TOKEN_COOKIE,
                path="/",
                domain=_cookie_domain(),
            )

            return response_obj
        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[SsoService] logout_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR
            )
