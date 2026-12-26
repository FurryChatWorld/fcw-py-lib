import contextvars
import time
from functools import wraps
from typing import Optional

from advanced_alchemy.config import RoutingConfig, RoutingStrategy, SQLAlchemySyncConfig
from advanced_alchemy.config.common import EngineConfig
from advanced_alchemy.routing.session import bind_group_var
from sqlalchemy.exc import OperationalError

from .. import settings
from ..validators import Tools

_request_session: contextvars.ContextVar = contextvars.ContextVar("request_session", default=None)


def _make_url(node: dict) -> str:
    """构建数据库连接 URL。"""
    raw_port = node.get("port", 3306)
    try:
        port = int(raw_port)
    except (ValueError, TypeError):
        port = 3306

    host = node.get("addr") or node.get("host") or "localhost"
    return Tools.get_database_url_mysql(
        username=settings.SQL_USERNAME,
        password=settings.SQL_PASSWORD,
        host=host,
        port=port,
        database=settings.SQL_DATABASE or "mysql",
    )


def _build_engine_config() -> EngineConfig:
    """从 SQL_ENGINE 环境变量构建 EngineConfig 实例。"""
    defaults = {
        "pool_size": 10,
        "max_overflow": 20,
        "pool_recycle": 60,
        "pool_pre_ping": True,
        "connect_args": {"connect_timeout": 20},
    }
    if settings.SQL_ENGINE and isinstance(settings.SQL_ENGINE, dict):
        required_keys = ["pool_size", "max_overflow", "pool_recycle"]
        missing = [k for k in required_keys if k not in settings.SQL_ENGINE]
        if missing:
            raise ValueError(f"SQL_ENGINE 参数不完整, 缺少必要的键: {', '.join(missing)}")
        defaults.update(settings.SQL_ENGINE)
    return EngineConfig(**defaults)


_initialized = False
_write_nodes: Optional[list] = None
_read_nodes: Optional[list] = None
engine_config: Optional[EngineConfig] = None
config: Optional[SQLAlchemySyncConfig] = None


def _ensure_init() -> None:
    global _initialized, _write_nodes, _read_nodes, engine_config, config
    if _initialized:
        return
    engine_config = _build_engine_config()
    _write_nodes = [n for n in settings.DBPOOL if n.get("w")]
    _read_nodes = [n for n in settings.DBPOOL if not n.get("w")]
    if not _write_nodes:
        raise ValueError("数据库配置错误: 至少需要一个写节点")
    if _read_nodes and _write_nodes:
        routing_config = RoutingConfig(
            engines={
                "default": [_make_url(n) for n in _write_nodes],
                "read": [_make_url(n) for n in _read_nodes],
            },
            default_group="default",
            read_group="read",
            routing_strategy=RoutingStrategy.ROUND_ROBIN,
            sticky_after_write=True,
            reset_stickiness_on_commit=False,
        )
        config = SQLAlchemySyncConfig(
            routing_config=routing_config,
            engine_config=engine_config,
            create_all=False,
        )
    else:
        config = SQLAlchemySyncConfig(
            connection_string=_make_url(_write_nodes[0]),
            engine_config=engine_config,
            create_all=False,
        )
    _initialized = True


def get_session():
    _ensure_init()
    session = _request_session.get()
    if session is not None:
        return session
    config.create_session_maker()
    session = config.session_maker()
    _request_session.set(session)
    return session


def get_session_maker():
    _ensure_init()
    config.create_session_maker()
    return config.session_maker


def create_tables() -> None:
    _ensure_init()
    from sqlalchemy import create_engine
    from sqlalchemy.pool import NullPool

    # 导入模型模块以注册 access / oidc_state / api_key / api_keys / webhook 表到 Base.metadata
    from . import access as _access  # noqa: F401
    from . import apikey as _apikey  # noqa: F401
    from . import legacy_apikey as _legacy_apikey  # noqa: F401
    from . import oidc as _oidc  # noqa: F401
    from . import webhook as _webhook  # noqa: F401
    from .base import Base

    write_url = _make_url(_write_nodes[0])
    engine = create_engine(write_url, poolclass=NullPool, connect_args={"connect_timeout": 20})
    try:
        for attempt in range(3):
            try:
                Base.metadata.create_all(bind=engine)
                return
            except OperationalError:
                if attempt == 2:
                    raise
                time.sleep(2**attempt)
    finally:
        engine.dispose()


def close_session() -> None:
    """关闭当前上下文的 session 并重置 ContextVar，避免连接泄漏。"""
    session = _request_session.get()
    if session is not None:
        try:
            session.close()
        except Exception:
            pass


def use_writer(func):
    """强制 session 走 writer 路由，避免读-改操作中验证性读取落到只读副本。"""

    @wraps(func)
    def wrapper(self, db, *args, **kwargs):
        token = bind_group_var.set("default")
        try:
            return func(self, db, *args, **kwargs)
        finally:
            bind_group_var.reset(token)

    return wrapper


__all__ = [
    "close_session",
    "create_tables",
    "get_session",
    "get_session_maker",
    "use_writer",
]
