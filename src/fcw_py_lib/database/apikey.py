import json
import time
from typing import Optional

from sqlalchemy import Boolean, Column, Integer, String, and_

from .base import Base
from .config import get_session, use_writer
from ..validators import Tools


def _parse_scopes(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    try:
        scopes = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(scopes, list):
        return []
    return [str(scope) for scope in scopes]


class DBApiKey(Base):
    """API Key 记录，只保存 Key 的哈希，不保存明文。"""

    __tablename__ = "api_key"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), nullable=False)
    description = Column(String(255), nullable=True)
    owner_id = Column(String(64), nullable=False, index=True)
    key_prefix = Column(String(64), index=True, nullable=False)
    key_hash = Column(String(64), unique=True, index=True, nullable=False)
    scopes = Column(String(512), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)
    expires_at = Column(Integer, nullable=True)
    created_at = Column(Integer, nullable=False)
    last_used_at = Column(Integer, nullable=True)
    revoked_at = Column(Integer, nullable=True)

    @staticmethod
    def _serialize(data: "DBApiKey", *, include_hash: bool = False) -> dict:
        result = {
            "id": data.id,
            "name": data.name,
            "description": data.description,
            "owner_id": data.owner_id,
            "key_prefix": data.key_prefix,
            "scopes": _parse_scopes(data.scopes),
            "is_active": bool(data.is_active),
            "is_revoked": bool(data.is_revoked),
            "expires_at": data.expires_at,
            "created_at": data.created_at,
            "last_used_at": data.last_used_at,
            "revoked_at": data.revoked_at,
        }
        if include_hash:
            result["key_hash"] = data.key_hash
        return result

    @use_writer
    def create_api_key_sql(
        self,
        db,
        *,
        name: str,
        description: Optional[str],
        owner_id: str,
        key_prefix: str,
        key_hash: str,
        scopes: list[str],
        expires_at: Optional[int],
        created_at: Optional[int] = None,
    ):
        """创建 API Key 记录。"""
        try:
            db_data = self.__class__(
                name=name,
                description=description,
                owner_id=owner_id,
                key_prefix=key_prefix,
                key_hash=key_hash,
                scopes=json.dumps(scopes, ensure_ascii=False),
                is_active=True,
                is_revoked=False,
                expires_at=expires_at,
                created_at=created_at if created_at is not None else int(time.time()),
                last_used_at=None,
                revoked_at=None,
            )

            db.add(db_data)
            db.commit()
            db.refresh(db_data)
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 创建成功",
                "data": self._serialize(db_data),
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 出现错误: {str(e)}"}

    def query_api_key_sql(
        self,
        db,
        *,
        key_id: Optional[int] = None,
        key_prefix: Optional[str] = None,
        key_hash: Optional[str] = None,
        owner_id: Optional[str] = None,
        is_revoked: Optional[bool] = None,
        is_active: Optional[bool] = None,
    ):
        """按条件查询单个 API Key 记录，包含内部校验所需的 key_hash。"""
        try:
            if key_id is None and key_prefix is None and key_hash is None and owner_id is None:
                return {
                    "status": "error",
                    "code": 400,
                    "message": "[api_key数据库] 请至少提供一个查询参数",
                }

            query_db = db.query(self.__class__)
            conditions = Tools.build_conditions(
                self.__class__,
                id=key_id,
                key_prefix=key_prefix,
                key_hash=key_hash,
                owner_id=owner_id,
            )

            if is_revoked is not None:
                conditions.append(self.__class__.is_revoked == is_revoked)
            if is_active is not None:
                conditions.append(self.__class__.is_active == is_active)

            if conditions:
                query_db = query_db.filter(and_(*conditions))

            data = query_db.first()
            if data:
                return {
                    "status": "success",
                    "code": 200,
                    "message": "[api_key数据库] 获取数据成功",
                    "data": self._serialize(data, include_hash=True),
                }

            return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到数据"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 出现错误: {str(e)}"}

    def query_api_keys_sql(self, db, *, owner_id: str):
        """列出指定归属下的全部 API Key 记录。"""
        try:
            rows = (
                db.query(self.__class__)
                .filter(self.__class__.owner_id == owner_id)
                .order_by(self.__class__.id.desc())
                .all()
            )
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 获取列表成功",
                "data": [self._serialize(row) for row in rows],
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 出现错误: {str(e)}"}

    @use_writer
    def revoke_api_key_sql(self, db, *, owner_id: str, key_id: int):
        """撤销指定归属下的 API Key，避免越权操作他人 Key。"""
        try:
            data = (
                db.query(self.__class__)
                .filter(and_(self.__class__.id == key_id, self.__class__.owner_id == owner_id))
                .first()
            )
            if not data:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到数据"}

            now = int(time.time())
            data.is_revoked = True
            data.is_active = False
            if data.revoked_at is None:
                data.revoked_at = now
            db.commit()
            db.refresh(data)
            return {
                "status": "success",
                "code": 200,
                "message": "[api_key数据库] 撤销成功",
                "data": self._serialize(data),
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 出现错误: {str(e)}"}

    @use_writer
    def update_last_used_at_sql(self, db, *, key_id: int, last_used_at: Optional[int] = None):
        """更新 API Key 最近使用时间。"""
        try:
            data = db.query(self.__class__).filter(self.__class__.id == key_id).first()
            if not data:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[api_key数据库] 未找到数据"}

            data.last_used_at = last_used_at if last_used_at is not None else int(time.time())
            db.commit()
            return {"status": "success", "code": 200, "message": "[api_key数据库] 更新成功"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[api_key数据库] 出现错误: {str(e)}"}


def db_apikey_sql():
    db = get_session()
    try:
        yield db
    finally:
        db.close()
