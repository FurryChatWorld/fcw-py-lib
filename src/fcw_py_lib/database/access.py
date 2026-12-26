import time

from sqlalchemy import Boolean, Column, Integer, String, and_, or_

from .base import Base
from .config import get_session, use_writer
from ..models import AccessModel
from ..validators import Tools
    
class DBAccess(Base):
    __tablename__ = "access"
    id = Column(Integer, primary_key=True, index=True)
    access_token = Column(String(256), unique=True, index=True)
    refresh_token = Column(String(64), unique=True, index=True)
    account = Column(String(32), nullable=False)
    is_revoked = Column(Boolean, default=False, nullable=False)
    expired = Column(Integer, nullable=True)
    
    def create_access_sql(self, db, data: AccessModel):
        """
        创建token记录
        """
        try:
            
            db_data = self.__class__(
                account=data.account,
                access_token=data.access_token,
                refresh_token=data.refresh_token,
                is_revoked=False,
                expired=data.expired,
            )
            
            db.add(db_data)
            db.commit()
            db.refresh(db_data)
            return {"status": "success", "code":200, "message": "[access数据库] 创建成功"}
        
        except Exception as e:
            db.rollback()
            return {"status": "error", "code":500, "message": f"[access数据库] 出现错误: {str(e)}"}
        
    @use_writer
    def query_access_sql(self, db, access_token: str = None, refresh_token: str = None, account: str = None, is_revoked: bool = False):
        """
        查询token记录
        """
        try:
            query_db = db.query(self.__class__)
            
            provided_params = sum(param is not None for param in [access_token, refresh_token, account])
            
            if provided_params == 0:
                return {"status": "error", "code": 400, "message": "[access数据库] 请至少提供一个参数"}
            
            conditions = Tools.build_conditions(
                self.__class__,
                account=account,
                access_token=access_token,
                refresh_token=refresh_token,
                is_revoked=is_revoked
            )
            
            
            if conditions:
                query_db = query_db.filter(and_(*conditions))
                
            data = query_db.first()
            if data:
                return {"status": "success", "code": 200, "message": "[access数据库] 获取会话数据成功", "data": 
                    {
                        "id": data.id,
                        "account": data.account,
                        "access_token": data.access_token,
                        "refresh_token": data.refresh_token,
                        "is_revoked": data.is_revoked,
                        "expired": data.expired
                    }
                }
                
            return {"status": "error", "code": 404, "message": "[access数据库] 未找到会话数据"}
            
        except Exception as e:
            db.rollback()
            return {"status": "error", "code":500, "message": f"[access数据库] 出现错误: {str(e)}"}
        
    @use_writer
    def revoke_access_sql(self, db, access_token: str = None , refresh_token: str = None):
        """
        撤销token记录
        """
        try:
            query_db = db.query(self.__class__).filter(
                or_(
                    self.__class__.access_token == access_token,
                    self.__class__.refresh_token == refresh_token
                )
            )
            data = query_db.first()
            
            if not data:
                db.rollback()
                return {"status": "error", "code": 404, "message": "[access数据库] 未找到刷新令牌"}
            
            data.is_revoked = True
            data.expired = int(time.time()) + (5 * 3600)
            db.commit()
            db.refresh(data)
            return {"status": "success", "code": 200, "message": "[access数据库] 刷新令牌已撤销"}
        except Exception as e:
            db.rollback()
            return {"status": "error", "code": 500, "message": f"[access数据库] 撤销刷新令牌失败: {str(e)}"}

def db_access_sql():
    db = get_session()
    try:
        yield db
    finally:
        db.close()
