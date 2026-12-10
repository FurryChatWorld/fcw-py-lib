from typing import Optional

from jose import ExpiredSignatureError, JWTError, jwt

ALGORITHM = "HS256"


class JWTAuth:
    @staticmethod
    def verify_token(token: str, SECRET_KEY: str) -> Optional[dict]:
        """验证令牌。

        :returns: 有效时为 payload 字典；已过期返回 ``{"expired": True, ...}``；无效返回 ``None``。
        """
        try:
            return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        except ExpiredSignatureError:
            return {"expired": True, "message": "Token has expired"}
        except JWTError:
            return None


__all__ = ["ALGORITHM", "JWTAuth"]
