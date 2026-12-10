import base64
import hashlib
import secrets
import time
from typing import Optional
from urllib.parse import parse_qsl, urlsplit

import loguru
from jose import jwt as jose_jwt

from ..settings import (
    CALLBACK_URL,
    CLIENT_ID,
    CLIENT_SECRET,
    OIDC_INTROSPECT_CACHE_TTL,
    OIDC_ISSUER,
    OIDC_SCOPE,
    SSO_URL,
)
from ..http import Requested
from ..validators import Desensitization

JWKS_CACHE_TTL = 3600
_INTROSPECT_CACHE_MAX_ENTRIES = 1024


class OIDCClientError(Exception):
    """OIDC 客户端协议错误"""

    def __init__(self, message: str, error: Optional[str] = None):
        super().__init__(message)
        self.error = error


class OIDCClientService:
    """标准 OIDC/OAuth2 客户端（RP）实现

    覆盖授权请求（PKCE + nonce）、授权码兑换、id_token 验签（JWKS）、
    userinfo、token introspection 与 revocation。
    """

    def __init__(
            self,
            sso_url: str,
            client_id: str,
            client_secret: str,
            redirect_uri: str,
            issuer: str = None,
            scope: str = OIDC_SCOPE,
    ):
        self.sso_url = (sso_url or "").rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.redirect_uri = redirect_uri
        self.issuer = (issuer or self.sso_url).rstrip("/")
        self.scope = scope
        self._jwks: Optional[list] = None
        self._jwks_expired_at = 0.0
        self._introspect_cache: dict = {}

    def _url(self, path: str) -> str:
        return f"{self.sso_url}{path}"

    def _client_auth(self) -> tuple:
        return (self.client_id, self.client_secret)

    # ── PKCE ──

    @staticmethod
    def create_code_verifier() -> str:
        """生成 RFC 7636 code_verifier（43 位）"""
        return secrets.token_urlsafe(32)

    @staticmethod
    def create_code_challenge(code_verifier: str) -> str:
        """由 code_verifier 生成 S256 code_challenge"""
        digest = hashlib.sha256(code_verifier.encode("ascii")).digest()
        return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")

    # ── 授权 ──

    async def start_authorization(self, state: str, nonce: str, code_verifier: str) -> str:
        """
        请求标准授权端点，返回 SSO 登录页所需的 sid。

        SSO 授权端点在创建会话后 302 到登录页（携带 sid），
        因此这里不跟随重定向，从 Location 中提取 sid。
        """
        params = {
            "response_type": "code",
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": self.scope,
            "state": state,
            "nonce": nonce,
            "code_challenge": self.create_code_challenge(code_verifier),
            "code_challenge_method": "S256",
        }
        response = await Requested.get_redirect(self._url("/oauth/authorize"), params=params)

        location = response.headers.get("location")
        if not location:
            loguru.logger.warning(
                f"[OIDCClientService] start_authorization - 授权端点响应异常: status={response.status_code}"
            )
            raise OIDCClientError("授权请求失败")

        query = dict(parse_qsl(urlsplit(location).query))
        if query.get("error"):
            loguru.logger.warning(
                f"[OIDCClientService] start_authorization - 授权请求被拒绝: error={query.get('error')}"
            )
            raise OIDCClientError(query.get("error_description") or "授权请求被拒绝", query.get("error"))

        sid = query.get("sid")
        if not sid:
            raise OIDCClientError("授权端点未返回 sid")

        loguru.logger.info(f"[OIDCClientService] start_authorization - 获取 sid 成功: sid={Desensitization.text(sid)}")
        return sid

    # ── 令牌 ──

    async def exchange_code(self, code: str, code_verifier: str) -> dict:
        """标准 authorization_code 兑换"""
        data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": self.redirect_uri,
            "code_verifier": code_verifier,
        }
        result = await Requested.post_form(self._url("/oauth/token"), data=data, auth=self._client_auth())

        if not isinstance(result, dict) or result.get("status_code") or not result.get("access_token"):
            message = result.get("message") if isinstance(result, dict) else None
            error = result.get("error") if isinstance(result, dict) else None
            loguru.logger.warning(f"[OIDCClientService] exchange_code - 授权码兑换失败: error={error}")
            raise OIDCClientError(message or "授权码兑换失败", error)

        return result

    async def refresh_access_token(self, refresh_token: str) -> dict:
        """标准 refresh_token 刷新（令牌轮换）"""
        data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        }
        result = await Requested.post_form(self._url("/oauth/token"), data=data, auth=self._client_auth())

        if not isinstance(result, dict) or result.get("status_code") or not result.get("access_token"):
            message = result.get("message") if isinstance(result, dict) else None
            error = result.get("error") if isinstance(result, dict) else None
            loguru.logger.warning(f"[OIDCClientService] refresh_access_token - 刷新失败: error={error}")
            raise OIDCClientError(message or "令牌刷新失败", error)

        return result

    async def get_client_credentials_token(self, audience: str = None) -> dict:
        """OAuth2 client_credentials 换取应用身份令牌（默认 300 秒）"""
        data = {"grant_type": "client_credentials"}
        if audience:
            data["audience"] = audience

        result = await Requested.post_form(self._url("/oauth/token"), data=data, auth=self._client_auth())

        if not isinstance(result, dict) or result.get("status_code") or not result.get("access_token"):
            message = result.get("message") if isinstance(result, dict) else None
            error = result.get("error") if isinstance(result, dict) else None
            loguru.logger.warning(f"[OIDCClientService] get_client_credentials_token - 换取失败: error={error}")
            raise OIDCClientError(message or "应用身份令牌获取失败", error)

        return result

    def get_client_credentials_token_sync(self, audience: str = None, timeout: float = 5.0) -> dict:
        """同步版 client_credentials 换取应用身份令牌（供同步预签名链路使用）"""
        data = {"grant_type": "client_credentials"}
        if audience:
            data["audience"] = audience

        result = Requested.post_form_sync(
            self._url("/oauth/token"), data=data, auth=self._client_auth(), timeout=timeout
        )

        if not isinstance(result, dict) or result.get("status_code") or not result.get("access_token"):
            message = result.get("message") if isinstance(result, dict) else None
            error = result.get("error") if isinstance(result, dict) else None
            loguru.logger.warning(f"[OIDCClientService] get_client_credentials_token_sync - 换取失败: error={error}")
            raise OIDCClientError(message or "应用身份令牌获取失败", error)

        return result

    # ── id_token / JWKS ──

    async def verify_id_token(self, id_token: str, access_token: str = None, nonce: str = None) -> dict:
        """校验 id_token 签名与声明（iss / aud / exp / nonce / at_hash）"""
        if not id_token:
            raise OIDCClientError("缺少 id_token")

        try:
            header = jose_jwt.get_unverified_header(id_token)
            key = await self._get_signing_key(header.get("kid"))
            claims = jose_jwt.decode(
                id_token,
                key,
                algorithms=["RS256"],
                audience=self.client_id,
                issuer=self.issuer,
                access_token=access_token,
            )
        except OIDCClientError:
            raise
        except Exception as e:
            loguru.logger.warning(f"[OIDCClientService] verify_id_token - 验证失败: {e}")
            raise OIDCClientError(f"id_token 验证失败: {e}")

        if nonce is not None and claims.get("nonce") != nonce:
            loguru.logger.warning("[OIDCClientService] verify_id_token - nonce 不一致")
            raise OIDCClientError("id_token nonce 校验失败")

        return claims

    async def _get_signing_key(self, kid: str) -> dict:
        keys = await self._load_jwks()
        key = self._pick_key(keys, kid)
        if key is None:
            keys = await self._load_jwks(force=True)
            key = self._pick_key(keys, kid)
        if key is None:
            raise OIDCClientError("未找到匹配的 id_token 签名密钥")
        return key

    @staticmethod
    def _pick_key(keys: list, kid: str) -> Optional[dict]:
        if not keys:
            return None
        if not kid:
            return keys[0] if len(keys) == 1 else None
        for key in keys:
            if key.get("kid") == kid:
                return key
        return None

    async def _load_jwks(self, force: bool = False) -> list:
        now = time.monotonic()
        if not force and self._jwks is not None and now < self._jwks_expired_at:
            return self._jwks

        result = await Requested.get(self._url("/.well-known/jwks.json"))
        keys = result.get("keys") if isinstance(result, dict) else None
        if not keys:
            raise OIDCClientError("JWKS 获取失败")

        self._jwks = keys
        self._jwks_expired_at = now + JWKS_CACHE_TTL
        return keys

    # ── userinfo / introspection / revocation ──

    async def get_userinfo(self, access_token: str) -> dict:
        """调用标准 userinfo 端点获取用户声明"""
        result = await Requested.get(
            self._url("/oauth/userinfo"),
            headers={"Authorization": f"Bearer {access_token}"},
        )

        if not isinstance(result, dict) or result.get("status_code"):
            raise OIDCClientError("userinfo 获取失败")

        return result

    async def verify_client_token(self, token: str, client_id: str) -> dict:
        """校验调用方应用身份令牌（client_credentials），audience 固定为本服务 client_id"""
        result = await Requested.post(
            self._url("/oauth/verify-client-token"),
            json={"token": token, "client_id": client_id, "audience": self.client_id},
        )

        if not isinstance(result, dict) or result.get("status_code"):
            loguru.logger.warning("[OIDCClientService] verify_client_token - 校验请求失败")
            return {"valid": False}

        return result

    async def introspect(self, token: str) -> dict:
        """RFC 7662 token introspection（带短 TTL 缓存）"""
        cached = self._cache_get(token)
        if cached is not None:
            return cached

        result = await Requested.post_form(
            self._url("/oauth/introspect"),
            data={"token": token, "token_type_hint": "access_token"},
            auth=self._client_auth(),
        )
        info = self._normalize_introspect(result)
        self._cache_set(token, info)
        return info

    def introspect_sync(self, token: str, timeout: float = 5.0) -> dict:
        """同步 token introspection（供同步鉴权链路使用）"""
        cached = self._cache_get(token)
        if cached is not None:
            return cached

        result = Requested.post_form_sync(
            self._url("/oauth/introspect"),
            data={"token": token, "token_type_hint": "access_token"},
            auth=self._client_auth(),
            timeout=timeout,
        )
        info = self._normalize_introspect(result)
        self._cache_set(token, info)
        return info

    @staticmethod
    def _normalize_introspect(result) -> dict:
        if not isinstance(result, dict) or result.get("status_code"):
            return {"active": False}
        return result

    async def revoke(self, token: str, token_type_hint: str = None) -> bool:
        """RFC 7009 令牌撤销；无效令牌同样视为成功"""
        if not token:
            return True

        data = {"token": token}
        if token_type_hint:
            data["token_type_hint"] = token_type_hint

        result = await Requested.post_form(self._url("/oauth/revoke"), data=data, auth=self._client_auth())
        self._cache_delete(token)

        if isinstance(result, dict) and result.get("status_code"):
            loguru.logger.warning(
                f"[OIDCClientService] revoke - 撤销请求失败: hint={token_type_hint}, status={result.get('status_code')}"
            )
            return False

        return True

    # ── introspection 缓存 ──

    @staticmethod
    def _cache_key(token: str) -> str:
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    def _cache_get(self, token: str) -> Optional[dict]:
        if OIDC_INTROSPECT_CACHE_TTL <= 0:
            return None

        key = self._cache_key(token)
        entry = self._introspect_cache.get(key)
        if not entry:
            return None

        expires_at, info = entry
        if time.monotonic() >= expires_at:
            self._introspect_cache.pop(key, None)
            return None

        return info

    def _cache_set(self, token: str, info: dict) -> None:
        if OIDC_INTROSPECT_CACHE_TTL <= 0:
            return

        if len(self._introspect_cache) >= _INTROSPECT_CACHE_MAX_ENTRIES:
            now = time.monotonic()
            for key in [k for k, (expires_at, _) in self._introspect_cache.items() if expires_at <= now]:
                self._introspect_cache.pop(key, None)
            if len(self._introspect_cache) >= _INTROSPECT_CACHE_MAX_ENTRIES:
                self._introspect_cache.clear()

        self._introspect_cache[self._cache_key(token)] = (time.monotonic() + OIDC_INTROSPECT_CACHE_TTL, info)

    def _cache_delete(self, token: str) -> None:
        self._introspect_cache.pop(self._cache_key(token), None)


oidc_service = OIDCClientService(
    sso_url=SSO_URL,
    client_id=CLIENT_ID,
    client_secret=CLIENT_SECRET,
    redirect_uri=CALLBACK_URL,
    issuer=OIDC_ISSUER,
)
