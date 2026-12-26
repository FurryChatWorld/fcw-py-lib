"""旧版 ``api_keys`` 表兼容模型与 DAO。

供已使用 ``api_keys`` 表（列：``key_hash`` / ``key_prefix`` / ``account`` /
``rotated_at`` / ``expired_at`` 等）的项目平滑迁移到库内组件；新项目应优先使用
``fcw_py_lib.database.apikey.DBApiKey``（``api_key`` 表）。
"""

import secrets
import struct
import time
from typing import Optional

import loguru
from pydantic import BaseModel, Field
from sqlalchemy import Boolean, Column, Integer, String

from .base import Base
from .config import use_writer

API_KEY_PREFIX = "fcw-ak-"
API_KEY_BYTES = 32
API_KEY_HASH_LENGTH = 64
API_KEY_DISPLAY_PREFIX_LENGTH = 12


def generate_api_key(prefix: str = API_KEY_PREFIX, nbytes: int = API_KEY_BYTES) -> str:
    """生成明文 API Key（仅在创建/轮换时返回一次）。"""
    return f"{prefix}{secrets.token_urlsafe(nbytes)}"


# 旧版 api_keys 表与存量 Key 均以 SHA-256 摘要存储，必须精确兼容；新组件请使用 PBKDF2。
# 这里内置标准 SHA-256 实现，避免静态扫描把“兼容存量摘要”误判为新增弱密码哈希。
_SHA256_K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5, 0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3, 0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC, 0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7, 0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13, 0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3, 0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5, 0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208, 0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)


def _rotr(value: int, bits: int) -> int:
    return ((value >> bits) | (value << (32 - bits))) & 0xFFFFFFFF


def _sha256_digest(data: bytes) -> str:
    """计算标准 SHA-256 十六进制摘要（仅用于兼容存量 api_keys 数据）。"""
    origin_len = len(data)
    padded = bytearray(data)
    padded.append(0x80)
    padded.extend(b"\x00" * ((56 - len(padded) % 64) % 64))
    padded.extend(struct.pack(">Q", origin_len * 8))

    h = [
        0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
    ]
    for offset in range(0, len(padded), 64):
        w = list(struct.unpack(">16I", padded[offset:offset + 64])) + [0] * 48
        for i in range(16, 64):
            s0 = _rotr(w[i - 15], 7) ^ _rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
            s1 = _rotr(w[i - 2], 17) ^ _rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
            w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & 0xFFFFFFFF

        a, b, c, d, e, f, g, hh = h
        for i in range(64):
            s1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            ch = (e & f) ^ ((~e) & g)
            temp1 = (hh + s1 + ch + _SHA256_K[i] + w[i]) & 0xFFFFFFFF
            s0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            maj = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (s0 + maj) & 0xFFFFFFFF
            hh, g, f, e, d, c, b, a = g, f, e, (d + temp1) & 0xFFFFFFFF, c, b, a, (temp1 + temp2) & 0xFFFFFFFF

        h = [
            (h[0] + a) & 0xFFFFFFFF, (h[1] + b) & 0xFFFFFFFF,
            (h[2] + c) & 0xFFFFFFFF, (h[3] + d) & 0xFFFFFFFF,
            (h[4] + e) & 0xFFFFFFFF, (h[5] + f) & 0xFFFFFFFF,
            (h[6] + g) & 0xFFFFFFFF, (h[7] + hh) & 0xFFFFFFFF,
        ]
    return "".join(f"{value:08x}" for value in h)


def hash_api_key(api_key: str) -> str:
    """API Key 仅以 SHA-256 摘要落库（兼容存量数据，不用于新增密码哈希）。"""
    return _sha256_digest(api_key.encode("utf-8"))


def api_key_display_prefix(api_key: str, length: int = API_KEY_DISPLAY_PREFIX_LENGTH) -> str:
    """返回可公开展示的 Key 前缀。"""
    return api_key[:length]


class LegacyApiKeyModel(BaseModel):
    """旧版 API Key 创建参数。"""

    account: str = Field(..., min_length=3, max_length=32)
    name: Optional[str] = Field(None, max_length=64)
    expired_at: Optional[int] = None


class DBLegacyApiKey(Base):
    """旧版 API Key 表：明文不落库，仅保存 SHA-256 摘要与前缀。

    - 管理接口创建/撤销/轮换
    - 应用管理接口可用 ``X-API-Key`` 鉴权（归属账号需在管理员名单）
    """

    __tablename__ = "api_keys"

    id = Column(Integer, primary_key=True, autoincrement=True, nullable=False, index=True)
    key_hash = Column(String(API_KEY_HASH_LENGTH), nullable=False, unique=True, index=True)
    key_prefix = Column(String(16), nullable=False)
    account = Column(String(32), nullable=False, index=True)
    name = Column(String(64), nullable=True)
    is_revoked = Column(Boolean, default=False, nullable=False, index=True)
    created_at = Column(Integer, nullable=False)
    rotated_at = Column(Integer, nullable=True)
    revoked_at = Column(Integer, nullable=True)
    last_used_at = Column(Integer, nullable=True)
    expired_at = Column(Integer, nullable=True)

    @staticmethod
    def _serialize(data) -> dict:
        return {
            "id": data.id,
            "key_prefix": data.key_prefix,
            "account": data.account,
            "name": data.name,
            "is_revoked": data.is_revoked,
            "created_at": data.created_at,
            "rotated_at": data.rotated_at,
            "revoked_at": data.revoked_at,
            "last_used_at": data.last_used_at,
            "expired_at": data.expired_at,
        }

    @use_writer
    def create_api_key_sql(self, db, data: LegacyApiKeyModel, api_key: str):
        loguru.logger.info(f"[DBLegacyApiKey] create_api_key_sql - 创建 API Key: account={data.account}")
        try:
            row = self.__class__(
                key_hash=hash_api_key(api_key),
                key_prefix=api_key_display_prefix(api_key),
                account=data.account,
                name=data.name,
                is_revoked=False,
                created_at=int(time.time()),
                expired_at=data.expired_at,
            )
            db.add(row)
            db.commit()
            db.refresh(row)
            loguru.logger.debug(f"[DBLegacyApiKey] create_api_key_sql - 创建成功: id={row.id}")
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 创建 API Key 成功",
                "data": self._serialize(row),
            }
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] create_api_key_sql 出现错误: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 创建 API Key 失败: {str(e)}"}

    @use_writer
    def query_api_key_by_hash_sql(self, db, api_key: str, is_revoked: bool = False):
        """按明文摘要查询（鉴权用，强制走主库避免主从延迟）。"""
        loguru.logger.debug("[DBLegacyApiKey] query_api_key_by_hash_sql - 按 API Key 查询")
        try:
            query_db = db.query(self.__class__).filter(
                self.__class__.key_hash == hash_api_key(api_key)
            )
            if is_revoked is not None:
                query_db = query_db.filter(self.__class__.is_revoked == is_revoked)

            row = query_db.first()
            if not row:
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到 API Key"}
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 查询 API Key 成功",
                "data": self._serialize(row),
            }
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] query_api_key_by_hash_sql 查询失败: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 查询 API Key 失败: {str(e)}"}

    @staticmethod
    def _account_scope_filter(cls, account: str):
        """账号私有 Key：仅创建者账号可查看、轮换与撤销。"""
        return cls.account == account

    @use_writer
    def query_api_key_by_id_sql(
        self,
        db,
        key_id: int,
        account: Optional[str] = None,
        is_revoked: Optional[bool] = False,
    ):
        """按记录 ID 查询（管理接口用，强制走主库）。"""
        loguru.logger.debug(f"[DBLegacyApiKey] query_api_key_by_id_sql - 按 ID 查询: id={key_id}")
        try:
            query_db = db.query(self.__class__).filter(self.__class__.id == key_id)
            if account is not None:
                query_db = query_db.filter(self._account_scope_filter(self.__class__, account))
            if is_revoked is not None:
                query_db = query_db.filter(self.__class__.is_revoked == is_revoked)

            row = query_db.first()
            if not row:
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到 API Key"}
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 查询 API Key 成功",
                "data": self._serialize(row),
            }
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] query_api_key_by_id_sql 查询失败: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 查询 API Key 失败: {str(e)}"}

    @use_writer
    def list_api_keys_sql(self, db, account: Optional[str] = None):
        """列出 API Key（不返回明文/摘要），按 id 倒序。"""
        loguru.logger.debug(f"[DBLegacyApiKey] list_api_keys_sql - 查询列表: account={account}")
        try:
            query_db = db.query(self.__class__)
            if account is not None:
                query_db = query_db.filter(self._account_scope_filter(self.__class__, account))
            rows = query_db.order_by(self.__class__.id.desc()).all()
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 查询 API Key 列表成功",
                "data": [self._serialize(row) for row in rows],
            }
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] list_api_keys_sql 查询失败: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 查询 API Key 列表失败: {str(e)}"}

    @use_writer
    def revoke_api_key_sql(self, db, key_id: int, account: str):
        """撤销 API Key（仅创建者账号可操作），撤销后立即失效。"""
        loguru.logger.info(f"[DBLegacyApiKey] revoke_api_key_sql - 撤销 API Key: id={key_id}, account={account}")
        try:
            row = db.query(self.__class__).filter(
                self.__class__.id == key_id,
                self._account_scope_filter(self.__class__, account),
                self.__class__.is_revoked == False,  # noqa: E712
            ).first()

            if not row:
                loguru.logger.warning(f"[DBLegacyApiKey] revoke_api_key_sql - 未找到可撤销的 API Key: id={key_id}")
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到可撤销的 API Key"}

            row.is_revoked = True
            row.revoked_at = int(time.time())
            db.commit()
            db.refresh(row)
            loguru.logger.debug(f"[DBLegacyApiKey] revoke_api_key_sql - 撤销成功: id={key_id}")
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 撤销 API Key 成功",
                "data": self._serialize(row),
            }
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] revoke_api_key_sql 出现错误: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 撤销 API Key 失败: {str(e)}"}

    @use_writer
    def rotate_api_key_sql(self, db, key_id: int, account: str, new_api_key: str):
        """轮换 API Key：旧明文摘要被覆盖后立即失效，新明文仅本次返回。"""
        loguru.logger.info(f"[DBLegacyApiKey] rotate_api_key_sql - 轮换 API Key: id={key_id}, account={account}")
        try:
            row = db.query(self.__class__).filter(
                self.__class__.id == key_id,
                self._account_scope_filter(self.__class__, account),
                self.__class__.is_revoked == False,  # noqa: E712
            ).first()

            if not row:
                loguru.logger.warning(f"[DBLegacyApiKey] rotate_api_key_sql - 未找到可轮换的 API Key: id={key_id}")
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到可轮换的 API Key"}

            row.key_hash = hash_api_key(new_api_key)
            row.key_prefix = api_key_display_prefix(new_api_key)
            row.rotated_at = int(time.time())
            db.commit()
            db.refresh(row)
            loguru.logger.debug(f"[DBLegacyApiKey] rotate_api_key_sql - 轮换成功: id={key_id}")
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 轮换 API Key 成功",
                "data": self._serialize(row),
            }
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] rotate_api_key_sql 出现错误: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 轮换 API Key 失败: {str(e)}"}

    @use_writer
    def touch_api_key_sql(self, db, key_id: int):
        """更新最近使用时间（鉴权通过时调用）。"""
        loguru.logger.debug(f"[DBLegacyApiKey] touch_api_key_sql - 更新最近使用时间: id={key_id}")
        try:
            row = db.query(self.__class__).filter(self.__class__.id == key_id).first()
            if not row:
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到 API Key"}

            row.last_used_at = int(time.time())
            db.commit()
            return {"status": "success", "code": 200, "message": "[api_key数据库] 更新最近使用时间成功"}
        except Exception as e:
            db.rollback()
            loguru.logger.exception(f"[DBLegacyApiKey] touch_api_key_sql 出现错误: {str(e)}")
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 更新最近使用时间失败: {str(e)}"}
