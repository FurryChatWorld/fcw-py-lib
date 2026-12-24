import hashlib
import hmac
import time
from typing import Iterable, Optional

import loguru
from fastapi import HTTPException, status

from ..api_response import ApiResponse
from ..database.apikey import DBApiKey
from ..database.config import get_session
from ..models import ApiKeyCreateModel
from ..validators import Desensitization, Tools

response = ApiResponse

API_KEY_PREFIX = "fcw"
KEY_PUBLIC_PART_LENGTH = 12
KEY_SECRET_LENGTH = 32
LAST_USED_UPDATE_INTERVAL = 60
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


class ApiKeyService:
    """API Key 通用服务：生成、查询、撤销与校验。"""

    def __init__(self, prefix: str = API_KEY_PREFIX, last_used_update_interval: int = LAST_USED_UPDATE_INTERVAL):
        self.prefix = prefix
        self.last_used_update_interval = last_used_update_interval

    def _generate_key_pair(self) -> tuple[str, str]:
        public_part = Tools.generate_bit_key(KEY_PUBLIC_PART_LENGTH)
        key_prefix = f"{self.prefix}_{public_part}"
        secret = Tools.generate_bit_key(KEY_SECRET_LENGTH)
        return key_prefix, f"{key_prefix}_{secret}"

    def _parse_key_prefix(self, raw_key: str) -> Optional[str]:
        head = f"{self.prefix}_"
        if not raw_key.startswith(head):
            return None
        remainder = raw_key[len(head):]
        public_part, sep, secret = remainder.partition("_")
        if not sep or not public_part or not secret:
            return None
        # 前缀与密钥均只包含字母数字；额外下划线说明格式非法
        if "_" in secret or len(public_part) != KEY_PUBLIC_PART_LENGTH:
            return None
        return f"{head}{public_part}"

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

            key_prefix = ""
            raw_key = ""
            for _ in range(5):
                key_prefix, raw_key = self._generate_key_pair()
                existing = db_apikey.query_api_key_sql(db, key_prefix=key_prefix)
                if existing.get("code") == 404:
                    break
                if existing.get("code") != 200:
                    return response.error(
                        "ApiKey.Create.Error",
                        "创建 API Key 失败",
                        code=status.HTTP_400_BAD_REQUEST,
                    )
            else:
                return response.error(
                    "ApiKey.Create.Error",
                    "创建 API Key 失败",
                    code=status.HTTP_400_BAD_REQUEST,
                )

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
            key_prefix = self._parse_key_prefix(raw_key)
            if not key_prefix:
                return response.error(
                    "ApiKey.Invalid",
                    "API Key 无效",
                    code=status.HTTP_401_UNAUTHORIZED,
                )

            db = get_session()
            db_apikey = DBApiKey()
            result = db_apikey.query_api_key_sql(db, key_prefix=key_prefix)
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
            actual_hash = _hash_key(raw_key)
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
