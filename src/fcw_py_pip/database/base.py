from advanced_alchemy.base import AdvancedDeclarativeBase


class Base(AdvancedDeclarativeBase):
    """所有 ORM 表模型的公共基类。"""

    __abstract__ = True


__all__ = ["Base"]
