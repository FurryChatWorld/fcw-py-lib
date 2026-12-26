"""集中读取环境变量。

环境变量名称与原 ``lib/loadenv.py`` 保持一致，方便现有项目平滑迁移。
本模块只在导入时读取环境变量，不会自动校验必填项；应用应在启动阶段按需调用
``check_env_vars()``。
"""

import json
import os
from typing import Any, Iterable, Optional

from dotenv import load_dotenv

load_dotenv()

# 状态
ENVIRONMENT = os.getenv("ENVIRONMENT", "development").lower()

# 接口文档端点（/docs、/redoc、/openapi.json）仅在本地开发环境可用
LOCAL_DEV_ENVIRONMENTS = ("dev", "development", "local")

# 客户端配置
CLIENT_ID = os.getenv("CLIENT_ID") or ""
CLIENT_SECRET = os.getenv("CLIENT_SECRET") or ""
SECRET_KEY = os.getenv("SECRET_KEY") or ""
SECRET_KEY_PANEL = os.getenv("SECRET_KEY_PANEL") or ""

# API Key 应用名（Key 格式 fcw-{应用名}-ak-{随机字符串}），未配置时回退 CLIENT_ID
API_KEY_APP_NAME = os.getenv("API_KEY_APP_NAME") or CLIENT_ID

# Webhook 投递配置
WEBHOOK_TIMEOUT = float(os.getenv("WEBHOOK_TIMEOUT", "10"))
WEBHOOK_MAX_ATTEMPTS = max(1, int(os.getenv("WEBHOOK_MAX_ATTEMPTS", "3")))
WEBHOOK_RETRY_BACKOFF = max(0.0, float(os.getenv("WEBHOOK_RETRY_BACKOFF", "0.5")))
WEBHOOK_SIGNATURE_TOLERANCE = max(0, int(os.getenv("WEBHOOK_SIGNATURE_TOLERANCE", "300")))
# Webhook 回调域名白名单（逗号分隔的域名后缀，如 furcw.net,example.com）。
# 为空表示不限域名，但仍拒绝解析到内网/环回/链路本地/保留地址的回调（防 SSRF）。
WEBHOOK_ALLOWED_DOMAINS = tuple(
    domain.strip().lower().strip(".")
    for domain in os.getenv("WEBHOOK_ALLOWED_DOMAINS", "").split(",")
    if domain.strip().strip(".")
)


def _positive_int_env(name: str, default: int) -> int:
    """读取正整数环境变量；缺失、非法值或非正数时回退默认值。"""
    try:
        value = int(os.getenv(name, str(default)))
    except (TypeError, ValueError):
        return default
    return value if value > 0 else default


# 请求体大小上限（字节），供 BodySizeLimitMiddleware 默认使用
MAX_REQUEST_BODY_BYTES = _positive_int_env("MAX_REQUEST_BODY_BYTES", 1024 * 1024)


def _json_env(name: str, default: Any) -> Any:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ValueError(f"环境变量 {name} 不是合法 JSON: {exc}") from exc


# MySQL 配置
SQL_USERNAME = os.getenv("SQL_USERNAME", "")
SQL_PASSWORD = os.getenv("SQL_PASSWORD", "")
SQL_DATABASE = os.getenv("SQL_DATABASE", "")
SQL_ENGINE = _json_env("SQL_ENGINE", {})
DBPOOL = _json_env("DBPOOL", [])

# SSO / OIDC 配置
SSO_URL = os.getenv("SSO_URL", "")
REDIRECT_URL = os.getenv("REDIRECT_URL", "")
CALLBACK_URL = os.getenv("CALLBACK_URL", "")
OIDC_ISSUER = (os.getenv("OIDC_ISSUER") or SSO_URL).rstrip("/")
OIDC_SCOPE = os.getenv("OIDC_SCOPE", "openid profile")
OIDC_INTROSPECT_CACHE_TTL = int(os.getenv("OIDC_INTROSPECT_CACHE_TTL", 10))

# 管理名单
ADMIN_PERMISSION_LIST = _json_env("ADMIN_PERMISSION_LIST", [])

ROOT_DOMAIN = os.getenv("ROOT_DOMAIN", "")
COOKIE_SECURE = os.getenv("COOKIE_SECURE", "")

# Cookie 名称前缀（共享父域下避免多应用同名 Cookie 互相覆盖）
COOKIE_PREFIX = os.getenv("COOKIE_PREFIX", "")
ACCESS_TOKEN_COOKIE = f"{COOKIE_PREFIX}_access_token" if COOKIE_PREFIX else "access_token"
REFRESH_TOKEN_COOKIE = f"{COOKIE_PREFIX}_refresh_token" if COOKIE_PREFIX else "refresh_token"
OAUTH_STATE_COOKIE = f"{COOKIE_PREFIX}_oauth_state" if COOKIE_PREFIX else "oauth_state"
OAUTH_REDIRECT_COOKIE = f"{COOKIE_PREFIX}_oauth_redirect" if COOKIE_PREFIX else "oauth_redirect"

# 请求限流
_is_serverless = "SCF_FUNCTIONNAME" in os.environ or "FC_CUSTOM_LISTEN_PORT" in os.environ
RATE_LIMIT_WINDOW = 1 if _is_serverless else int(os.getenv("RATE_LIMIT_WINDOW", 60))
RATE_LIMIT_MAX = 1000000 if _is_serverless else int(os.getenv("RATE_LIMIT_MAX", 5))
# 可信反向代理（IP 或 CIDR）；仅当直连对端属于该列表时才解析 X-Real-IP / X-Forwarded-For
TRUSTED_PROXIES = _json_env("TRUSTED_PROXIES", [])

# CORS
ALLOW_ORIGINS = _json_env("ALLOW_ORIGINS", [])

# 邮箱域名黑名单
EMAIL_DOMAIN = _json_env("EMAIL_DOMAIN", [])

# 日志
LOG_OUTPUT_ADDRESS = os.getenv("LOG_ADDRESS") or None

# 腾讯云 COS（保留原有变量名，供现有项目直接复用）
TENCENT_SECRET_ID = os.getenv("TENCENT_SECRET_ID")
TENCENT_SECRET_KEY = os.getenv("TENCENT_SECRET_KEY")
TENCENT_COS_REGION = os.getenv("TENCENT_COS_REGION")
TENCENT_COS_BUCKET = os.getenv("TENCENT_COS_BUCKET")
COS_URL = os.getenv("COS_URL")
COS_ENDPOINT_TEMPLATE = os.getenv("COS_ENDPOINT_TEMPLATE", "https://{bucket}.cos.{region}.tencentcos.cn")

# 云函数运行角色注入的临时凭据
TENCENTCLOUD_SECRETID = os.getenv("TENCENTCLOUD_SECRETID")
TENCENTCLOUD_SECRETKEY = os.getenv("TENCENTCLOUD_SECRETKEY")
TENCENTCLOUD_SESSIONTOKEN = os.getenv("TENCENTCLOUD_SESSIONTOKEN")

# 手动传入的角色 ARN 与 SecurityToken（可选）
TENCENT_ROLE_ARN = os.getenv("TENCENT_ROLE_ARN")
TENCENT_SECURITY_TOKEN = os.getenv("TENCENT_SECURITY_TOKEN")

COS_SECURITY_TOKEN = TENCENT_SECURITY_TOKEN or TENCENTCLOUD_SESSIONTOKEN
if COS_SECURITY_TOKEN:
    COS_SECRET_ID = TENCENTCLOUD_SECRETID or TENCENT_SECRET_ID
    COS_SECRET_KEY = TENCENTCLOUD_SECRETKEY or TENCENT_SECRET_KEY
else:
    COS_SECRET_ID = TENCENT_SECRET_ID
    COS_SECRET_KEY = TENCENT_SECRET_KEY

REQUIRED_ENV_VARS = [
    "CLIENT_ID",
    "CLIENT_SECRET",
    "SECRET_KEY",
    "SQL_USERNAME",
    "SQL_PASSWORD",
    "DBPOOL",
    "SSO_URL",
    "REDIRECT_URL",
    "CALLBACK_URL",
    "ADMIN_PERMISSION_LIST",
    "ROOT_DOMAIN",
    "ALLOW_ORIGINS",
    "TENCENT_COS_REGION",
    "TENCENT_COS_BUCKET",
    "COS_URL",
]


def docs_enabled(environment: Optional[str] = None) -> bool:
    """接口文档端点仅在本地开发环境（dev / development / local）开启。"""
    env = (environment if environment is not None else ENVIRONMENT).lower()
    return env in LOCAL_DEV_ENVIRONMENTS


def check_env_vars(
    required_vars: Optional[Iterable[str]] = None,
    *,
    require_cos: bool = True,
    require_db: bool = True,
) -> None:
    """校验环境变量。

    ``required_vars`` 为空时使用 :data:`REQUIRED_ENV_VARS`，保持旧项目行为。
    不使用 COS/数据库的项目可以显式传入 ``require_cos=False`` / ``require_db=False``。
    """
    names = list(REQUIRED_ENV_VARS if required_vars is None else required_vars)
    missing_vars = [var for var in names if not os.getenv(var)]
    if missing_vars:
        raise ValueError(f"以下环境变量未设置: {', '.join(missing_vars)}")

    if require_cos and not (COS_SECRET_ID and COS_SECRET_KEY):
        raise ValueError(
            "腾讯云 COS 凭据未配置：请设置 TENCENT_SECRET_ID/TENCENT_SECRET_KEY，"
            "或在云函数中配置运行角色（系统会自动注入 TENCENTCLOUD_SECRETID/TENCENTCLOUD_SECRETKEY）"
        )

    if require_db and (not DBPOOL or len(DBPOOL) < 1):
        raise ValueError("DBPOOL 不能为空")
