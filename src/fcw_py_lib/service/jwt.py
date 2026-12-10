import time
from typing import Optional

from fastapi import status

from ..api_response import ApiResponse
from ..database.access import DBAccess
from ..database.config import get_session

response = ApiResponse


class JWTService:
    def verify_token_service(self, credentials: str) -> Optional[dict]:
        """验证访问令牌（本地 access 表校验，不依赖 SSO）。

        校验顺序：存在性 → 是否吊销 → 是否过期。
        - 令牌不存在：404（前端不刷新，按未登录处理）
        - 已吊销：401
        - 已过期：401 Token.Expired，前端拦截器会自动调用 /api/v1/token/refresh 换新
        - 历史数据中 expired 为空的记录也视为过期，触发一次刷新后由刷新流程写入新值
        """
        if not credentials:
            return response.error(
                "Token.Verify.ErrorAccount",
                "Token 验证失败",
                code=status.HTTP_401_UNAUTHORIZED,
                data={"status": False},
            )

        try:
            db_access = DBAccess()
            value_data = db_access.query_access_sql(
                get_session(), access_token=credentials, is_revoked=None
            )
        except Exception:
            value_data = {"code": 500}

        if value_data.get("code") == 404:
            return response.error(
                "Token.Verify.NotFound",
                "Token 未找到",
                code=status.HTTP_404_NOT_FOUND,
                data={"status": False},
            )

        if value_data.get("code") != 200:
            return response.error(
                "Token.Verify.ErrorAccount",
                "Token 验证失败",
                code=status.HTTP_401_UNAUTHORIZED,
                data={"status": False},
            )

        record = value_data.get("data") or {}

        if record.get("is_revoked"):
            return response.error(
                "Token.Revoked",
                "Token 已被吊销",
                code=status.HTTP_401_UNAUTHORIZED,
                data={"status": False},
            )

        account = record.get("account")
        expired = record.get("expired")
        now = int(time.time())

        if not account or not expired or int(expired) <= now:
            return response.error(
                "Token.Expired",
                "访问令牌已过期",
                code=status.HTTP_401_UNAUTHORIZED,
                data={"status": False},
            )

        return response.success(
            "Token 验证成功",
            data={
                "status": True,
                "account": account,
                "outTime": int(expired) - now,
            },
        )
