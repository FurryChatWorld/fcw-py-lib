"""模型通用约束：常量与校验函数。

各业务模块的请求模型统一从这里导入约束，避免在多个模块中重复定义校验逻辑。
"""

import re
from typing import Optional
from urllib.parse import urlsplit

_WEBHOOK_EVENT_PATTERN = re.compile(r"^[A-Za-z0-9_.*-]+$")


def _validate_webhook_url(value: str) -> str:
    """校验 Webhook 回调地址：仅允许合法的 http/https URL。"""
    url = value.strip()
    if not url:
        raise ValueError("Webhook URL 不能为空")
    if len(url) > 2048:
        raise ValueError("Webhook URL 长度不能超过 2048")
    if any(char.isspace() for char in url):
        raise ValueError("Webhook URL 不能包含空白字符")
    parsed = urlsplit(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("Webhook URL 必须是合法的 http/https 地址")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Webhook URL 不能包含用户名或密码")
    return url


def _validate_webhook_events(value: list[str]) -> list[str]:
    """校验并去重 Webhook 订阅事件列表。"""
    cleaned: list[str] = []
    for event in value:
        event = event.strip()
        if not event or len(event) > 128:
            raise ValueError("webhook 事件名称长度必须为 1-128")
        if _WEBHOOK_EVENT_PATTERN.fullmatch(event) is None:
            raise ValueError("webhook 事件名称只能包含字母、数字、下划线、点、连字符与星号")
        if event not in cleaned:
            cleaned.append(event)
    if not cleaned:
        raise ValueError("至少需要订阅一个事件")
    return cleaned


def _validate_webhook_secret(value: Optional[str]) -> Optional[str]:
    """校验 Webhook 签名密钥。"""
    if value is None:
        return None
    value = value.strip()
    if len(value) < 8 or len(value) > 128:
        raise ValueError("Webhook 签名密钥长度必须为 8-128")
    if any(char.isspace() for char in value):
        raise ValueError("Webhook 签名密钥不能包含空白字符")
    return value
