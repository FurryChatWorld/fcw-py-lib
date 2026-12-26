import hashlib
import hmac
import re
import time
from typing import Callable, Iterable, Optional

import loguru
from fastapi import HTTPException, status

from .. import settings
from ..api_response import ApiResponse
from ..database.apikey import DBApiKey
from ..database.config import get_session
from ..database.legacy_apikey import (
    API_KEY_PREFIX,
    DBLegacyApiKey,
    LegacyApiKeyModel,
    generate_api_key,
)
from ..models import ApiKeyCreateModel
from ..validators import Desensitization, Tools

response = ApiResponse

KEY_BRAND = "fcw"
KEY_MARKER = "ak"
KEY_SECRET_LENGTH = 32
LAST_USED_UPDATE_INTERVAL = 60
_DEFAULT_APP_NAME = "app"
API_KEY_HASH_SALT = b"fcw_api_key_hash_v1"
API_KEY_HASH_ITERATIONS = 600_000


def _hash_key(raw_key: str) -> str:
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        raw_key.encode("utf-8"),
        API_KEY_HASH_SALT,
        API_KEY_HASH_ITERATIONS,
    )
    return derived.hex()


def _normalize_app_name(app_name: str) -> str:
    """规范化应用名：小写、移除多余的 FCW 前缀、仅保留字母数字与连字符。"""
    normalized = (app_name or "").strip().lower()
    if normalized.startswith(f"{KEY_BRAND}-"):
        normalized = normalized[len(f"{KEY_BRAND}-"):]
    normalized = re.sub(r"[^a-z0-9-]+", "-", normalized)
    normalized = re.sub(r"-{2,}", "-", normalized).strip("-")
    return normalized


class ApiKeyService:
    """API Key 通用服务：生成、查询、撤销与校验。"""

    def __init__(
        self,
        app_name: Optional[str] = None,
        last_used_update_interval: int = LAST_USED_UPDATE_INTERVAL,
    ):
        raw_app_name = settings.API_KEY_APP_NAME if app_name is None else app_name
        self.app_name = _normalize_app_name(raw_app_name) or _DEFAULT_APP_NAME
        self.key_prefix = f"{KEY_BRAND}-{self.app_name}-{KEY_MARKER}"
        self.last_used_update_interval = last_used_update_interval

    def _generate_key_pair(self) -> tuple[str, str]:
        secret = Tools.generate_bit_key(KEY_SECRET_LENGTH)
        return self.key_prefix, f"{self.key_prefix}-{secret}"

    def _is_valid_key_format(self, raw_key: str) -> bool:
        head = f"{self.key_prefix}-"
        if not raw_key.startswith(head):
            return False
        secret = raw_key[len(head):]
        return len(secret) == KEY_SECRET_LENGTH and re.fullmatch(r"[A-Za-z0-9]+", secret) is not None

    @staticmethod
    def _public_record(record: dict) -> dict:
        result = dict(record)
        result.pop("key_hash", None)
        return result

    def create_key_service(self, account: str, data: ApiKeyCreateModel):
        """为指定账户创建 API Key，明文仅在本次响应返回。"""
        try:
            if not account:
                return response.error(
                    "ApiKey.Create.Error",
                    "创建 API Key 失败",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            db = get_session()
            db_apikey = DBApiKey()
            now = int(time.time())
            expires_at = now + data.expires_in if data.expires_in else None
            key_prefix, raw_key = self._generate_key_pair()

            created = db_apikey.create_api_key_sql(
                db,
                name=data.name,
                description=data.description,
                owner_id=account,
                key_prefix=key_prefix,
                key_hash=_hash_key(raw_key),
                scopes=list(data.scopes),
                expires_at=expires_at,
                created_at=now,
            )
            if created.get("code") != 200:
                loguru.logger.warning(
                    f"[ApiKeyService] create_key_service - 创建失败: key_prefix={key_prefix}"
                )
                return response.error(
                    "ApiKey.Create.Error",
                    "创建 API Key 失败",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            payload = self._public_record(created["data"])
            payload["key"] = raw_key
            loguru.logger.info(
                f"[ApiKeyService] create_key_service - 创建成功: owner={Desensitization.text(account)}, "
                f"key_prefix={key_prefix}"
            )
            return response.success("创建 API Key 成功", payload)

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[ApiKeyService] create_key_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def list_keys_service(self, account: str):
        """列出指定账户下的所有 API Key 元信息。"""
        try:
            db = get_session()
            result = DBApiKey().query_api_keys_sql(db, owner_id=account)
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            data = [self._public_record(item) for item in result.get("data") or []]
            return response.success("获取 API Key 列表成功", data)

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[ApiKeyService] list_keys_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def get_key_service(self, account: str, key_id: int):
        """查询指定账户下的单个 API Key 元信息。"""
        try:
            db = get_session()
            result = DBApiKey().query_api_key_sql(db, key_id=key_id, owner_id=account)
            if result.get("code") == 404:
                return response.error(
                    "ApiKey.NotFound",
                    "API Key 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            return response.success("获取 API Key 成功", self._public_record(result["data"]))

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[ApiKeyService] get_key_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def revoke_key_service(self, account: str, key_id: int):
        """撤销指定账户下的 API Key。"""
        try:
            db = get_session()
            result = DBApiKey().revoke_api_key_sql(db, owner_id=account, key_id=key_id)
            if result.get("code") == 404:
                return response.error(
                    "ApiKey.NotFound",
                    "API Key 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            loguru.logger.info(
                f"[ApiKeyService] revoke_key_service - 撤销成功: "
                f"owner={Desensitization.text(account)}, key_id={key_id}"
            )
            return response.success("撤销 API Key 成功", {"status": True})

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[ApiKeyService] revoke_key_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def verify_key_service(self, raw_key: Optional[str], required_scopes: Optional[Iterable[str]] = None):
        """校验 API Key 并返回通用身份信息；供独立鉴权依赖或业务代码直接调用。"""
        try:
            if not raw_key or not isinstance(raw_key, str):
                return response.error(
                    "ApiKey.Missing",
                    "缺少 API Key",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            raw_key = raw_key.strip()
            if not self._is_valid_key_format(raw_key):
                return response.error(
                    "ApiKey.Invalid",
                    "API Key 无效",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            db = get_session()
            db_apikey = DBApiKey()
            actual_hash = _hash_key(raw_key)
            result = db_apikey.query_api_key_sql(db, key_hash=actual_hash)
            if result.get("code") == 404:
                return response.error(
                    "ApiKey.Invalid",
                    "API Key 无效",
                    code=status.HTTP_401_UNAUTHORIZED,
                )
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            record = result["data"]
            expected_hash = record.get("key_hash") or ""
            if not expected_hash or not hmac.compare_digest(actual_hash, expected_hash):
                return response.error(
                    "ApiKey.Invalid",
                    "API Key 无效",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            if record.get("is_revoked"):
                return response.error(
                    "ApiKey.Revoked",
                    "API Key 已被撤销",
                    code=status.HTTP_401_UNAUTHORIZED,
                )
            if not record.get("is_active"):
                return response.error(
                    "ApiKey.Disabled",
                    "API Key 已被禁用",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            now = int(time.time())
            expires_at = record.get("expires_at")
            if expires_at is not None and int(expires_at) <= now:
                return response.error(
                    "ApiKey.Expired",
                    "API Key 已过期",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            scopes = record.get("scopes") or []
            if isinstance(required_scopes, str):
                required = [required_scopes]
            else:
                required = list(required_scopes or [])
            missing_scopes = [scope for scope in required if scope not in scopes]
            if missing_scopes:
                return response.error(
                    "ApiKey.ScopeDenied",
                    "API Key 权限不足",
                    code=status.HTTP_403_FORBIDDEN,
                    data={"missing_scopes": missing_scopes},
                )

            last_used_at = record.get("last_used_at")
            should_touch = (
                self.last_used_update_interval > 0
                and (last_used_at is None or now - int(last_used_at) >= self.last_used_update_interval)
            )
            if should_touch:
                touched = db_apikey.update_last_used_at_sql(db, key_id=record["id"], last_used_at=now)
                if touched.get("code") != 200:
                    loguru.logger.warning(
                        f"[ApiKeyService] verify_key_service - 更新 last_used_at 失败: key_id={record['id']}"
                    )

            return response.success(
                "API Key 验证成功",
                {
                    "key_id": record["id"],
                    "owner_id": record["owner_id"],
                    "name": record["name"],
                    "scopes": scopes,
                    "expires_at": expires_at,
                },
            )

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[ApiKeyService] verify_key_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )


class LegacyApiKeyService:
    """旧版 ``api_keys`` 表兼容服务。

    适用于沿用 ``fcw-ak-{随机串}``（SHA-256 摘要、12 位前缀）、按 ``account``
    归属、需要 ``rotate`` 语义的既有项目（如 UGC）。新项目请优先使用
    :class:`ApiKeyService`（``api_key`` 表、PBKDF2、scopes）。
    """

    def __init__(self, key_generator: Optional[Callable[[], str]] = None):
        self.key_generator = key_generator or generate_api_key
        self.key_prefix = API_KEY_PREFIX

    def _generate_key(self) -> str:
        raw_key = self.key_generator()
        if not isinstance(raw_key, str) or not raw_key.startswith(self.key_prefix):
            raise ValueError(f"API Key 生成器必须返回 {self.key_prefix} 开头的字符串")
        return raw_key

    @staticmethod
    def _public_data(data: dict, api_key: Optional[str] = None, notice: Optional[str] = None) -> dict:
        result = {
            "id": data.get("id"),
            "key_prefix": data.get("key_prefix"),
            "account": data.get("account"),
            "name": data.get("name"),
            "is_revoked": data.get("is_revoked"),
            "created_at": data.get("created_at"),
            "rotated_at": data.get("rotated_at"),
            "revoked_at": data.get("revoked_at"),
            "last_used_at": data.get("last_used_at"),
            "expired_at": data.get("expired_at"),
        }
        if api_key is not None:
            result["api_key"] = api_key
        if notice is not None:
            result["notice"] = notice
        return result

    def create_api_key_service(
        self,
        account: str,
        name: Optional[str] = None,
        expired_at: Optional[int] = None,
    ):
        """为指定账号创建旧格式 API Key，明文仅在本次响应返回。"""
        loguru.logger.info(f"[LegacyApiKeyService] create_api_key_service - 创建 API Key: account={account}")
        try:
            if expired_at is not None and int(expired_at) <= int(time.time()):
                loguru.logger.warning("[LegacyApiKeyService] create_api_key_service - 过期时间已过")
                return response.error(
                    "APIKey.Create.ExpiredAt.Invalid",
                    "过期时间必须晚于当前时间",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            api_key = self._generate_key()
            model = LegacyApiKeyModel(
                account=account,
                name=name,
                expired_at=int(expired_at) if expired_at is not None else None,
            )

            db_next = get_session()
            value = DBLegacyApiKey().create_api_key_sql(db_next, model, api_key)
            if value.get("code") != 200:
                return response.error(
                    "APIKey.Create.Failure",
                    "创建 API Key 失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            loguru.logger.info(
                f"[LegacyApiKeyService] create_api_key_service - 创建成功: id={value['data']['id']}"
            )
            return response.success(
                "API Key 创建成功",
                data=self._public_data(
                    value["data"],
                    api_key=api_key,
                    notice="api_key 仅本次返回明文，请立即保存；后续查询只返回前缀",
                ),
            )
        except HTTPException:
            raise
        except Exception:
            loguru.logger.exception("[LegacyApiKeyService] create_api_key_service - 服务器内部错误")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def list_api_keys_service(self, account: str):
        """列出当前账号创建的 API Key（不含明文）。"""
        try:
            db_next = get_session()
            value = DBLegacyApiKey().list_api_keys_sql(db_next, account=account)
            if value.get("code") != 200:
                return response.error(
                    "APIKey.List.Error",
                    "API Key 列表查询失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            items = [self._public_data(row) for row in (value.get("data") or [])]
            return response.success(
                "API Key 列表查询成功",
                data={"total": len(items), "items": items},
            )
        except HTTPException:
            raise
        except Exception:
            loguru.logger.exception("[LegacyApiKeyService] list_api_keys_service - 服务器内部错误")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def revoke_api_key_service(self, key_id: int, account: str):
        """撤销指定 API Key（仅创建者账号可操作），撤销后立即失效。"""
        loguru.logger.info(
            f"[LegacyApiKeyService] revoke_api_key_service - 撤销 API Key: id={key_id}, account={account}"
        )
        try:
            db_next = get_session()
            value = DBLegacyApiKey().revoke_api_key_sql(db_next, key_id=key_id, account=account)

            if value.get("code") == 404:
                return response.error(
                    "APIKey.Revoke.NotFound",
                    "未找到可撤销的 API Key",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if value.get("code") != 200:
                return response.error(
                    "APIKey.Revoke.Failure",
                    "撤销 API Key 失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            loguru.logger.info(f"[LegacyApiKeyService] revoke_api_key_service - 撤销成功: id={key_id}")
            return response.success(
                "API Key 撤销成功",
                data=self._public_data(value["data"]),
            )
        except HTTPException:
            raise
        except Exception:
            loguru.logger.exception("[LegacyApiKeyService] revoke_api_key_service - 服务器内部错误")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def rotate_api_key_service(self, key_id: int, account: str):
        """轮换指定 API Key（仅创建者账号可操作），旧 Key 立即失效，新明文仅本次返回。"""
        loguru.logger.info(
            f"[LegacyApiKeyService] rotate_api_key_service - 轮换 API Key: id={key_id}, account={account}"
        )
        try:
            db = DBLegacyApiKey()
            db_next = get_session()

            current = db.query_api_key_by_id_sql(db_next, key_id=key_id, account=account, is_revoked=False)
            if current.get("code") == 404:
                return response.error(
                    "APIKey.Rotate.NotFound",
                    "未找到可轮换的 API Key",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if current.get("code") != 200:
                return response.error(
                    "APIKey.Rotate.Failure",
                    "轮换 API Key 失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            expired_at = current["data"].get("expired_at")
            if expired_at is not None and int(expired_at) <= int(time.time()):
                return response.error(
                    "APIKey.Rotate.Expired",
                    "API Key 已过期，请重新创建",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            api_key = self._generate_key()
            value = db.rotate_api_key_sql(db_next, key_id=key_id, account=account, new_api_key=api_key)
            if value.get("code") == 404:
                return response.error(
                    "APIKey.Rotate.NotFound",
                    "未找到可轮换的 API Key",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if value.get("code") != 200:
                return response.error(
                    "APIKey.Rotate.Failure",
                    "轮换 API Key 失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            loguru.logger.info(f"[LegacyApiKeyService] rotate_api_key_service - 轮换成功: id={key_id}")
            return response.success(
                "API Key 轮换成功",
                data=self._public_data(
                    value["data"],
                    api_key=api_key,
                    notice="api_key 仅本次返回明文，请立即保存；旧 Key 已立即失效",
                ),
            )
        except HTTPException:
            raise
        except Exception:
            loguru.logger.exception("[LegacyApiKeyService] rotate_api_key_service - 服务器内部错误")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def verify_api_key_service(self, api_key: str) -> dict:
        """校验 X-API-Key，成功返回归属账号等信息，失败抛 401。"""
        if not api_key:
            response.error(
                "APIKey.Verify.Missing",
                "缺少 API Key",
                code=status.HTTP_401_UNAUTHORIZED,
            )

        try:
            db = DBLegacyApiKey()
            db_next = get_session()
            value = db.query_api_key_by_hash_sql(db_next, api_key=api_key, is_revoked=False)

            if value.get("code") != 200:
                loguru.logger.warning("[LegacyApiKeyService] verify_api_key_service - API Key 无效")
                response.error(
                    "APIKey.Verify.Failure",
                    "API Key 无效或已撤销",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            data = value["data"]
            expired_at = data.get("expired_at")
            if expired_at is not None and int(expired_at) <= int(time.time()):
                loguru.logger.warning(
                    f"[LegacyApiKeyService] verify_api_key_service - API Key 已过期: id={data.get('id')}"
                )
                response.error(
                    "APIKey.Verify.Expired",
                    "API Key 已过期",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            db.touch_api_key_sql(db_next, key_id=data["id"])
            loguru.logger.debug(f"[LegacyApiKeyService] verify_api_key_service - 校验通过: id={data.get('id')}")
            return data
        except HTTPException:
            raise
        except Exception:
            loguru.logger.exception("[LegacyApiKeyService] verify_api_key_service - 服务器内部错误")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )
