import json
import time
from typing import Any, Optional

from sqlalchemy import Boolean, Column, Integer, String, Text, and_

from .base import Base
from .config import get_session, use_writer
from ..validators import Tools


def _parse_events(raw: Optional[str]) -> list[str]:
    if not raw:
        return []
    try:
        events = json.loads(raw)
    except (TypeError, ValueError):
        return []
    if not isinstance(events, list):
        return []
    return [str(event) for event in events]


def _parse_payload(raw: Optional[str]) -> Any:
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return raw


class DBWebhook(Base):
    """Webhook 订阅记录，保存回调地址、签名密钥与订阅事件。"""

    __tablename__ = "webhook"
    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), nullable=False)
    description = Column(String(255), nullable=True)
    owner_id = Column(String(64), nullable=False, index=True)
    url = Column(String(2048), nullable=False)
    secret = Column(String(128), nullable=False)
    events = Column(String(1024), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    created_at = Column(Integer, nullable=False)
    updated_at = Column(Integer, nullable=False)

    @staticmethod
    def _serialize(data: "DBWebhook", *, include_secret: bool = False) -> dict:
        result = {
            "id": data.id,
            "name": data.name,
            "description": data.description,
            "owner_id": data.owner_id,
            "url": data.url,
            "events": _parse_events(data.events),
            "is_active": bool(data.is_active),
            "created_at": data.created_at,
            "updated_at": data.updated_at,
        }
        if include_secret:
            result["secret"] = data.secret
        return result

    @use_writer
    def create_webhook_sql(
        self,
        db,
        *,
        name: str,
        description: Optional[str],
        owner_id: str,
        url: str,
        secret: str,
        events: list[str],
        is_active: bool = True,
        created_at: Optional[int] = None,
    ):
        """创建 Webhook 订阅记录，返回值不包含签名密钥。"""
        try:
            now = created_at if created_at is not None else int(time.time())
            db_data = self.__class__(
                name=name,
                description=description,
                owner_id=owner_id,
                url=url,
                secret=secret,
                events=json.dumps(events, ensure_ascii=False),
                is_active=bool(is_active),
                created_at=now,
                updated_at=now,
            )

            db.add(db_data)
            db.commit()
            db.refresh(db_data)
            return {
                "status": "success",
                "code": 200,
                "message": "[webhook数据库] 创建成功",
                "data": self._serialize(db_data),
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

    def query_webhook_sql(
        self,
        db,
        *,
        webhook_id: Optional[int] = None,
        owner_id: Optional[str] = None,
        include_secret: bool = False,
    ):
        """按 ID 与归属查询单个 Webhook 记录。"""
        try:
            if webhook_id is None and owner_id is None:
                return {
                    "status": "error",
                    "code": 400,
                    "message": "[webhook数据库] 请至少提供一个查询参数",
                }

            conditions = Tools.build_conditions(
                self.__class__,
                id=webhook_id,
                owner_id=owner_id,
            )
            query_db = db.query(self.__class__)
            if conditions:
                query_db = query_db.filter(and_(*conditions))

            data = query_db.first()
            if data:
                return {
                    "status": "success",
                    "code": 200,
                    "message": "[webhook数据库] 获取数据成功",
                    "data": self._serialize(data, include_secret=include_secret),
                }

            return {"status": "error", "code": 404, "message": "[webhook数据库] 未找到数据"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

    def query_webhooks_sql(
        self,
        db,
        *,
        owner_id: Optional[str] = None,
        is_active: Optional[bool] = None,
        include_secret: bool = False,
    ):
        """列出 Webhook 记录，可按归属与启用状态过滤。"""
        try:
            query_db = db.query(self.__class__)
            conditions = Tools.build_conditions(
                self.__class__,
                owner_id=owner_id,
                is_active=is_active,
            )
            if conditions:
                query_db = query_db.filter(and_(*conditions))

            rows = query_db.order_by(self.__class__.id.desc()).all()
            return {
                "status": "success",
                "code": 200,
                "message": "[webhook数据库] 获取列表成功",
                "data": [self._serialize(row, include_secret=include_secret) for row in rows],
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

    @use_writer
    def update_webhook_sql(
        self,
        db,
        *,
        owner_id: str,
        webhook_id: int,
        updates: dict[str, Any],
    ):
        """更新指定归属下的 Webhook 字段，避免越权修改他人记录。"""
        try:
            allowed_fields = {"name", "description", "url", "secret", "events", "is_active"}
            cleaned = {key: value for key, value in updates.items() if key in allowed_fields}
            if not cleaned:
                return {"status": "error", "code": 400, "message": "[webhook数据库] 没有可更新的字段"}

            data = (
                db.query(self.__class__)
                .filter(and_(self.__class__.id == webhook_id, self.__class__.owner_id == owner_id))
                .first()
            )
            if not data:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[webhook数据库] 未找到数据"}

            for key, value in cleaned.items():
                if key == "events":
                    value = json.dumps(value, ensure_ascii=False)
                elif key == "is_active":
                    value = bool(value)
                setattr(data, key, value)
            data.updated_at = int(time.time())
            db.commit()
            db.refresh(data)
            return {
                "status": "success",
                "code": 200,
                "message": "[webhook数据库] 更新成功",
                "data": self._serialize(data),
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

    @use_writer
    def delete_webhook_sql(self, db, *, owner_id: str, webhook_id: int):
        """删除指定归属下的 Webhook 及其投递记录。"""
        try:
            data = (
                db.query(self.__class__)
                .filter(and_(self.__class__.id == webhook_id, self.__class__.owner_id == owner_id))
                .first()
            )
            if not data:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[webhook数据库] 未找到数据"}

            db.query(DBWebhookDelivery).filter(DBWebhookDelivery.webhook_id == webhook_id).delete(
                synchronize_session=False
            )
            db.delete(data)
            db.commit()
            return {"status": "success", "code": 200, "message": "[webhook数据库] 删除成功"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

class DBWebhookDelivery(Base):
    """Webhook 投递记录，用于追踪每次事件投递的结果。"""

    __tablename__ = "webhook_delivery"
    id = Column(Integer, primary_key=True, index=True)
    webhook_id = Column(Integer, nullable=False, index=True)
    event = Column(String(128), nullable=False)
    payload = Column(Text, nullable=True)
    status = Column(String(16), default="pending", nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    response_code = Column(Integer, nullable=True)
    error = Column(Text, nullable=True)
    created_at = Column(Integer, nullable=False)
    completed_at = Column(Integer, nullable=True)

    @staticmethod
    def _serialize(data: "DBWebhookDelivery") -> dict:
        return {
            "id": data.id,
            "webhook_id": data.webhook_id,
            "event": data.event,
            "payload": _parse_payload(data.payload),
            "status": data.status,
            "attempts": data.attempts,
            "response_code": data.response_code,
            "error": data.error,
            "created_at": data.created_at,
            "completed_at": data.completed_at,
        }

    @use_writer
    def create_delivery_sql(
        self,
        db,
        *,
        webhook_id: int,
        event: str,
        payload: Any,
        status: str = "pending",
        attempts: int = 0,
        created_at: Optional[int] = None,
    ):
        """创建 Webhook 投递记录。"""
        try:
            db_data = self.__class__(
                webhook_id=webhook_id,
                event=event,
                payload=json.dumps(payload, ensure_ascii=False, default=str),
                status=status,
                attempts=attempts,
                response_code=None,
                error=None,
                created_at=created_at if created_at is not None else int(time.time()),
                completed_at=None,
            )
            db.add(db_data)
            db.commit()
            db.refresh(db_data)
            return {
                "status": "success",
                "code": 200,
                "message": "[webhook数据库] 投递记录创建成功",
                "data": self._serialize(db_data),
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

    @use_writer
    def update_delivery_sql(
        self,
        db,
        *,
        delivery_id: int,
        status: str,
        attempts: int,
        response_code: Optional[int] = None,
        error: Optional[str] = None,
        completed_at: Optional[int] = None,
    ):
        """更新投递状态与结果。"""
        try:
            data = db.query(self.__class__).filter(self.__class__.id == delivery_id).first()
            if not data:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[webhook数据库] 未找到投递记录"}

            data.status = status
            data.attempts = attempts
            data.response_code = response_code
            data.error = error
            data.completed_at = completed_at if completed_at is not None else int(time.time())
            db.commit()
            db.refresh(data)
            return {
                "status": "success",
                "code": 200,
                "message": "[webhook数据库] 投递状态更新成功",
                "data": self._serialize(data),
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}

    def query_deliveries_sql(self, db, *, webhook_id: int, limit: int = 50):
        """按时间倒序列出某个 Webhook 的最近投递记录。"""
        try:
            limit = max(1, min(int(limit), 200))
            rows = (
                db.query(self.__class__)
                .filter(self.__class__.webhook_id == webhook_id)
                .order_by(self.__class__.id.desc())
                .limit(limit)
                .all()
            )
            return {
                "status": "success",
                "code": 200,
                "message": "[webhook数据库] 获取投递列表成功",
                "data": [self._serialize(row) for row in rows],
            }

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[webhook数据库] 出现错误: {str(e)}"}


def db_webhook_sql():
    db = get_session()
    try:
        yield db
    finally:
        db.close()
