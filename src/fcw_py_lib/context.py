import os
import sys
from contextvars import ContextVar
from typing import Any, Optional

import loguru

from . import settings

trace_id_var: ContextVar[str] = ContextVar("trace_id", default="")

_DEFAULT = object()


def _trace_id_patcher(record: dict) -> None:
    record["extra"]["trace_id"] = trace_id_var.get()


def setup_logger(log_output_address: Any = _DEFAULT) -> None:
    """配置 loguru：stderr + 可选文件输出。

    不传 ``log_output_address`` 时使用 ``LOG_ADDRESS`` 环境变量；
    传 ``None`` 可显式关闭文件输出。
    """
    if log_output_address is _DEFAULT:
        log_output_address = settings.LOG_OUTPUT_ADDRESS

    loguru.logger.configure(patcher=_trace_id_patcher)
    loguru.logger.remove()
    loguru.logger.add(
        sys.stderr,
        level="INFO",
        format="{time:HH:mm:ss.SSS} | {level:7} | [{extra[trace_id]:.8}] | {message}",
    )
    if log_output_address is not None:
        target = str(log_output_address)
        if target.endswith(("/", os.sep)):
            log_path = os.path.join(target, "app.log")
        else:
            log_path = target
        try:
            loguru.logger.add(
                log_path,
                retention="1 day",
                format="{time:YYYY-MM-DD HH:mm:ss.SSS} | {level:7} | [{extra[trace_id]:.8}] | {message}",
            )
        except OSError:
            loguru.logger.warning(f"日志文件无法写入，仅使用 stderr: {log_path}")


__all__ = ["setup_logger", "trace_id_var"]
