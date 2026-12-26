import time

from sqlalchemy import Column, Integer, String

from .base import Base
from .config import get_session, use_writer


class DBOIDCState(Base):
    """OIDC 登录请求状态（state / nonce / PKCE code_verifier）"""
    __tablename__ = "oidc_state"
    id = Column(Integer, primary_key=True, index=True)
    state = Column(String(32), unique=True, index=True, nullable=False)
    nonce = Column(String(64), nullable=False)
    code_verifier = Column(String(128), nullable=False)
    create_time = Column(Integer, nullable=False)

    @use_writer
    def create_state_sql(self, db, state: str, nonce: str, code_verifier: str):
        """创建 OIDC 登录状态记录"""
        try:
            db_data = self.__class__(
                state=state,
                nonce=nonce,
                code_verifier=code_verifier,
                create_time=int(time.time()),
            )

            db.add(db_data)
            db.commit()
            db.refresh(db_data)
            return {"status": "success", "code": 200, "message": "[oidc_state数据库] 创建成功"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[oidc_state数据库] 出现错误: {str(e)}"}

    @use_writer
    def query_state_sql(self, db, state: str):
        """查询 OIDC 登录状态记录"""
        try:
            data = db.query(self.__class__).filter(self.__class__.state == state).first()

            if data:
                return {"status": "success", "code": 200, "message": "[oidc_state数据库] 获取数据成功", "data":
                    {
                        "id": data.id,
                        "state": data.state,
                        "nonce": data.nonce,
                        "code_verifier": data.code_verifier,
                        "create_time": data.create_time,
                    }
                }

            return {"status": "error", "code": 404, "message": "[oidc_state数据库] 未找到数据"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[oidc_state数据库] 出现错误: {str(e)}"}

    @use_writer
    def delete_expired_state_sql(self, db, before: int):
        """清理创建时间早于 before 的历史状态记录"""
        try:
            deleted_count = db.query(self.__class__).filter(
                self.__class__.create_time < before
            ).delete(synchronize_session=False)

            db.commit()
            return {"status": "success", "code": 200, "message": f"[oidc_state数据库] 清理 {deleted_count} 条过期数据"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[oidc_state数据库] 出现错误: {str(e)}"}

    @use_writer
    def delete_state_sql(self, db, state: str):
        """删除已消费的 OIDC 登录状态记录"""
        try:
            deleted_count = db.query(self.__class__).filter(
                self.__class__.state == state
            ).delete(synchronize_session=False)

            if deleted_count == 0:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[oidc_state数据库] 未找到数据"}

            db.commit()
            return {"status": "success", "code": 200, "message": "[oidc_state数据库] 删除成功"}

        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[oidc_state数据库] 出现错误: {str(e)}"}


def db_oidc_state_sql():
    db = get_session()
    try:
        yield db
    finally:
        db.close()
