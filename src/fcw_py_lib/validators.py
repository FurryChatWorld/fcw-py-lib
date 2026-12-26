import base64
import re
import secrets
import string
from typing import Iterable, Optional
from urllib.parse import quote

import bleach
import markdown

from . import settings
from .msgpack_codec import BYTES_MARKER


class AccountVerification:
    """账户验证工具类。"""

    @staticmethod
    def is_valid_email(email: str) -> bool:
        pattern = r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$"
        return re.match(pattern, email) is not None

    @staticmethod
    def is_email_blacklisted(email: str, domain_blacklist: Optional[Iterable[str]] = None) -> bool:
        try:
            domains = settings.EMAIL_DOMAIN if domain_blacklist is None else domain_blacklist
            if not domains or "@" not in email:
                return False
            email_domain = email.split("@")[1].lower()
            return email_domain in [d.lower() for d in domains]
        except Exception:
            return False

    @staticmethod
    def is_valid_email_with_blacklist(
        email: str,
        domain_blacklist: Optional[Iterable[str]] = None,
    ) -> bool:
        return AccountVerification.is_valid_email(email) and not AccountVerification.is_email_blacklisted(
            email, domain_blacklist
        )

    @staticmethod
    def is_valid_account(account: str) -> bool:
        if len(account) < 3 or len(account) > 20:
            return False
        return bool(re.match(r"^[a-zA-Z0-9_.-]+$", account))

    @staticmethod
    def is_valid_password(password: str) -> bool:
        if len(password) < 8:
            return False
        return bool(re.search(r"[A-Z]", password)) and bool(re.search(r"[a-z]", password)) and bool(
            re.search(r"\d", password)
        )

    @staticmethod
    def is_valid_name(name: str) -> bool:
        if len(name) < 1 or len(name) > 30:
            return False
        return bool(re.match(r"^[\u4e00-\u9fa5a-zA-Z0-9\s]+$", name))


class Desensitization:
    """数据脱敏工具类。"""

    @staticmethod
    def email(email: str) -> str:
        if "@" not in email:
            return email
        local, domain = email.split("@", 1)
        if len(local) <= 4:
            return f"{local[:2]}******@{domain}"
        return f"{local[:2]}******{local[-2:]}@{domain}"

    @staticmethod
    def account(account: str) -> str:
        if not account:
            return account
        if len(account) <= 4:
            return account[:2] + "******" + account[-1:] if len(account) > 2 else account
        return f"{account[:2]}******{account[-2:]}"

    @staticmethod
    def text(text: str, prefix: int = 2, suffix: int = 2) -> str:
        if not text or len(text) <= prefix + suffix:
            return text
        return f"{text[:prefix]}******{text[-suffix:]}"


class Tools:
    """通用工具类。"""

    @staticmethod
    def generate_bit_key(length: Optional[int] = None) -> str:
        if length is None or length <= 0:
            raise ValueError("Length must be specified")
        characters = string.ascii_letters + string.digits
        return "".join(secrets.choice(characters) for _ in range(length))

    @staticmethod
    def build_conditions(cls, **kwargs) -> list:
        conditions = []
        for field_name, value in kwargs.items():
            if value is not None:
                field = getattr(cls, field_name, None)
                if field is not None:
                    conditions.append(field == value)
        return conditions

    @staticmethod
    def get_database_url_mysql(
        username: Optional[str] = None,
        password: Optional[str] = None,
        host: Optional[str] = None,
        port: Optional[str | int] = None,
        database: Optional[str] = None,
    ) -> str:
        username = settings.SQL_USERNAME if username is None else username
        password = settings.SQL_PASSWORD if password is None else password
        if not all([username, password, host, port]):
            raise ValueError(
                "数据库连接参数不完整，请确保环境变量 SQL_USERNAME、SQL_PASSWORD、SQL_HOST 和 SQL_PORT 已正确设置。"
            )
        db_name = database or settings.SQL_DATABASE or "mysql"
        return f"mysql+pymysql://{quote(username)}:{quote(password)}@{host}:{port}/{db_name}"

    @staticmethod
    def md_to_html(md_text: str, extensions: Optional[list] = None) -> str:
        if not md_text:
            return ""
        if extensions is None:
            extensions = ["tables", "fenced_code", "codehilite"]
        html = markdown.markdown(md_text, extensions=extensions, output_format="html")
        return bleach.clean(
            html,
            tags=[
                "p", "br", "strong", "em", "h1", "h2", "h3", "h4", "h5", "h6",
                "ul", "ol", "li", "blockquote", "code", "pre", "table", "thead",
                "tbody", "tr", "th", "td", "a", "img", "hr", "div", "span",
            ],
            attributes={
                "a": ["href", "title", "target"],
                "img": ["src", "alt", "title"],
                "td": ["colspan", "rowspan"],
                "th": ["colspan", "rowspan"],
            },
            protocols=["http", "https", "mailto"],
            strip=True,
        )

    @staticmethod
    def sanitize_md_content(
        md_text: str,
        *,
        allowed_tags: Optional[Iterable[str]] = None,
        allowed_attributes: Optional[dict[str, Iterable[str]]] = None,
        allowed_protocols: Optional[Iterable[str]] = None,
    ) -> str:
        """清洗 Markdown/HTML 内容，默认剔除脚本、事件属性与 ``class`` / ``id`` / ``style``。

        可通过 ``allowed_tags`` / ``allowed_attributes`` / ``allowed_protocols`` 覆盖默认白名单。
        """
        if not md_text:
            return ""
        tags = list(allowed_tags) if allowed_tags is not None else [
            "p", "br", "strong", "em", "b", "i", "u", "s", "del", "ins",
            "h1", "h2", "h3", "h4", "h5", "h6",
            "ul", "ol", "li", "blockquote", "pre", "code", "hr",
            "table", "thead", "tbody", "tr", "th", "td",
            "a", "img", "span", "div", "sup", "sub",
        ]
        if allowed_attributes is not None:
            attributes = {tag: list(attrs) for tag, attrs in allowed_attributes.items()}
        else:
            attributes = {
                "a": ["href", "title", "target", "rel"],
                "img": ["src", "alt", "title", "width", "height"],
                "td": ["colspan", "rowspan"],
                "th": ["colspan", "rowspan"],
            }
        protocols = list(allowed_protocols) if allowed_protocols is not None else ["http", "https", "mailto", "ftp"]
        return bleach.clean(
            md_text,
            tags=tags,
            attributes=attributes,
            protocols=protocols,
            strip=True,
            strip_comments=True,
        )


def coerce_hex_bytes(v, *, allow_none: bool = True):
    if v is None and allow_none:
        return None
    if isinstance(v, dict) and BYTES_MARKER in v and len(v) == 1:
        v = base64.b64decode(v[BYTES_MARKER])
    if isinstance(v, bytes):
        return v
    if isinstance(v, str):
        return bytes.fromhex(v)
    raise ValueError("must be hex string or bytes")


__all__ = [
    "AccountVerification",
    "Desensitization",
    "Tools",
    "coerce_hex_bytes",
]
