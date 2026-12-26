import asyncio
import fnmatch
import hashlib
import hmac
import json
import re
import time
from dataclasses import dataclass
from typing import Any, Callable, Iterable, Optional

import loguru
from fastapi import HTTPException, status

from .. import settings
from ..api_response import ApiResponse
from ..database.config import get_session
from ..database.webhook import DBWebhook, DBWebhookDelivery
from ..http import Requested
from ..models import WebhookCreateModel, WebhookUpdateModel
from ..validators import Desensitization, Tools
from ..webhook_guard import build_pinned_transport, resolve_webhook_target, webhook_url_rejection_reason

response = ApiResponse

WEBHOOK_SECRET_PREFIX = "whsec_"
WEBHOOK_SECRET_LENGTH = 48
WEBHOOK_USER_AGENT = "FCW-Webhook/1.0"
SIGNATURE_HEADER = "X-FCW-Signature"
TIMESTAMP_HEADER = "X-FCW-Timestamp"
EVENT_HEADER = "X-FCW-Event"
DELIVERY_HEADER = "X-FCW-Delivery"
SIGNATURE_PREFIX = "sha256="
DISPATCH_EVENT_PATTERN = re.compile(r"^[A-Za-z0-9_.-]+$")
ERROR_TEXT_LIMIT = 300


def build_webhook_signature(
    secret: str,
    timestamp: int | str,
    body: str | bytes,
    prefix: str = SIGNATURE_PREFIX,
) -> str:
    """生成 Webhook 请求签名：HMAC-SHA256(secret, ``{timestamp}.{body}``)。"""
    body_bytes = body.encode("utf-8") if isinstance(body, str) else body
    signed_payload = f"{timestamp}.".encode("utf-8") + body_bytes
    digest = hmac.new(secret.encode("utf-8"), signed_payload, hashlib.sha256).hexdigest()
    return f"{prefix}{digest}"


def verify_webhook_signature(
    secret: str,
    body: str | bytes,
    signature: str,
    timestamp: int | str,
    *,
    tolerance: Optional[int] = None,
    now: Optional[int] = None,
    prefix: str = SIGNATURE_PREFIX,
) -> bool:
    """校验 Webhook 签名与时间戳，默认按 ``WEBHOOK_SIGNATURE_TOLERANCE`` 防重放。"""
    if tolerance is None:
        tolerance = settings.WEBHOOK_SIGNATURE_TOLERANCE
    try:
        timestamp_value = int(timestamp)
    except (TypeError, ValueError):
        return False
    if tolerance >= 0:
        current = int(time.time() if now is None else now)
        if abs(current - timestamp_value) > tolerance:
            return False
    expected = build_webhook_signature(secret, timestamp_value, body, prefix=prefix)
    return hmac.compare_digest(expected, str(signature or ""))


def _generate_secret() -> str:
    return f"{WEBHOOK_SECRET_PREFIX}{Tools.generate_bit_key(WEBHOOK_SECRET_LENGTH)}"


@dataclass(frozen=True)
class WebhookFormat:
    """Webhook 请求格式配置，用于适配不同项目的请求头与载荷约定。

    默认值保持 FCW 通用格式（``X-FCW-*`` 请求头、``created_at`` 载荷字段），
    旧项目可自定义为 ``X-UGC-*`` 请求头与 ``timestamp`` 字段等。
    """

    signature_header: str = SIGNATURE_HEADER
    timestamp_header: str = TIMESTAMP_HEADER
    event_header: Optional[str] = EVENT_HEADER
    delivery_header: Optional[str] = DELIVERY_HEADER
    signature_prefix: str = SIGNATURE_PREFIX
    timestamp_field: str = "created_at"
    user_agent: Optional[str] = WEBHOOK_USER_AGENT
    payload_builder: Optional[Callable[[str, int, Any], Any]] = None

    def build_payload(self, event: str, timestamp: int, data: Any) -> Any:
        """构造 JSON 载荷。"""
        if self.payload_builder is not None:
            return self.payload_builder(event, timestamp, data)
        return {
            "event": event,
            self.timestamp_field: timestamp,
            "data": data,
        }

    def build_headers(
        self,
        *,
        event: str,
        timestamp: int,
        body: str | bytes,
        secret: Optional[str] = None,
        delivery_id: Optional[int] = None,
    ) -> dict[str, str]:
        """构造请求头；未提供 secret 时不附加签名头。"""
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self.user_agent:
            headers["User-Agent"] = self.user_agent
        if self.event_header:
            headers[self.event_header] = event
        headers[self.timestamp_header] = str(timestamp)
        if self.delivery_header and delivery_id is not None:
            headers[self.delivery_header] = str(delivery_id)
        if secret:
            headers[self.signature_header] = build_webhook_signature(
                secret,
                timestamp,
                body,
                prefix=self.signature_prefix,
            )
        return headers


class WebhookSender:
    """无数据库依赖的 Webhook 事件发送器。

    支持自定义请求头/载荷格式、重试与可选的 SSRF 防护（发送前解析并校验公网地址，
    固定连接已校验 IP，防 DNS rebinding）。
    """

    def __init__(
        self,
        timeout: Optional[float] = None,
        max_attempts: Optional[int] = None,
        retry_backoff: Optional[float] = None,
        *,
        format: Optional[WebhookFormat] = None,
        ssrf_protect: bool = False,
        allowed_domains: Optional[Iterable[str]] = None,
        retry_all_failures: bool = False,
        body_keyword: str = "data",
    ):
        self.timeout = settings.WEBHOOK_TIMEOUT if timeout is None else timeout
        raw_attempts = settings.WEBHOOK_MAX_ATTEMPTS if max_attempts is None else max_attempts
        self.max_attempts = max(1, int(raw_attempts))
        raw_backoff = settings.WEBHOOK_RETRY_BACKOFF if retry_backoff is None else retry_backoff
        self.retry_backoff = max(0.0, float(raw_backoff))
        self.format = format or WebhookFormat()
        self.ssrf_protect = bool(ssrf_protect)
        self.allowed_domains = tuple(allowed_domains) if allowed_domains is not None else None
        self.retry_all_failures = bool(retry_all_failures)
        if body_keyword not in ("data", "content"):
            raise ValueError("body_keyword 仅支持 data 或 content")
        self.body_keyword = body_keyword

    @staticmethod
    def _parse_response_result(result: Any) -> tuple[Optional[int], Optional[str], bool]:
        """解析 ``Requested.post(return_response=True)`` 返回值，得到响应码/错误/是否成功。"""
        if hasattr(result, "is_success") and hasattr(result, "status_code"):
            response_code = int(result.status_code)
            if result.is_success:
                return response_code, None, True
            response_text = str(getattr(result, "text", "") or "")[:ERROR_TEXT_LIMIT]
            error = f"HTTP {response_code}: {response_text}" if response_text else f"HTTP {response_code}"
            return response_code, error, False
        if isinstance(result, dict):
            raw_code = result.get("status_code")
            try:
                response_code = int(raw_code) if raw_code is not None else None
            except (TypeError, ValueError):
                response_code = None
            return response_code, str(result.get("message") or "请求失败"), False
        return None, "未知响应", False

    async def send(
        self,
        url: str,
        event: str,
        data: Any,
        *,
        secret: Optional[str] = None,
        timestamp: Optional[int] = None,
        delivery_id: Optional[int] = None,
    ) -> dict:
        """向指定回调地址发送一条事件并返回投递结果。"""
        now = int(time.time() if timestamp is None else timestamp)
        body_obj = self.format.build_payload(event, now, data)
        body = json.dumps(body_obj, ensure_ascii=False, separators=(",", ":"), default=str)
        headers = self.format.build_headers(
            event=event,
            timestamp=now,
            body=body,
            secret=secret,
            delivery_id=delivery_id,
        )

        target = None
        if self.ssrf_protect:
            reason, target = resolve_webhook_target(url, allowed_domains=self.allowed_domains)
            if reason or target is None:
                loguru.logger.warning(
                    f"[WebhookSender] 回调地址不安全，跳过发送: event={event}, reason={reason}"
                )
                return {
                    "status": "failed",
                    "attempts": 0,
                    "response_code": None,
                    "error": f"回调地址不安全: {reason}",
                    "timestamp": now,
                }

        attempts = 0
        response_code: Optional[int] = None
        error: Optional[str] = None
        succeeded = False
        for attempt in range(1, self.max_attempts + 1):
            attempts = attempt
            result: Any = None
            try:
                kwargs: dict[str, Any] = {
                    self.body_keyword: body,
                    "headers": headers,
                    "timeout": self.timeout,
                    "return_response": True,
                }
                if target is not None:
                    kwargs["transport"] = build_pinned_transport(target)
                result = await Requested.post(url, **kwargs)
            except Exception as e:
                response_code = None
                error = f"请求异常: {str(e)}"

            if result is not None:
                response_code, error, succeeded = self._parse_response_result(result)
                if succeeded:
                    break

            if self.retry_all_failures:
                retryable = not succeeded
            else:
                retryable = (
                    response_code is None
                    or response_code in (408, 429)
                    or response_code >= 500
                )
            if not retryable:
                break
            if attempt < self.max_attempts and self.retry_backoff > 0:
                await asyncio.sleep(self.retry_backoff * (2 ** (attempt - 1)))

        final_status = "success" if succeeded else "failed"
        error_text = error[:1000] if error else None
        return {
            "status": final_status,
            "attempts": attempts,
            "response_code": response_code,
            "error": error_text,
            "timestamp": now,
        }


class WebhookService:
    """Webhook 订阅管理、事件分发、签名与投递记录服务。"""

    def __init__(
        self,
        timeout: Optional[float] = None,
        max_attempts: Optional[int] = None,
        retry_backoff: Optional[float] = None,
        *,
        webhook_format: Optional[WebhookFormat] = None,
        ssrf_protect: bool = False,
        allowed_domains: Optional[Iterable[str]] = None,
        retry_all_failures: bool = False,
        body_keyword: str = "data",
    ):
        self.timeout = settings.WEBHOOK_TIMEOUT if timeout is None else timeout
        raw_attempts = settings.WEBHOOK_MAX_ATTEMPTS if max_attempts is None else max_attempts
        self.max_attempts = max(1, int(raw_attempts))
        raw_backoff = settings.WEBHOOK_RETRY_BACKOFF if retry_backoff is None else retry_backoff
        self.retry_backoff = max(0.0, float(raw_backoff))
        self.webhook_format = webhook_format or WebhookFormat()
        self.ssrf_protect = bool(ssrf_protect)
        self.allowed_domains = tuple(allowed_domains) if allowed_domains is not None else None
        self._sender = WebhookSender(
            timeout=self.timeout,
            max_attempts=self.max_attempts,
            retry_backoff=self.retry_backoff,
            format=self.webhook_format,
            ssrf_protect=self.ssrf_protect,
            allowed_domains=self.allowed_domains,
            retry_all_failures=retry_all_failures,
            body_keyword=body_keyword,
        )

    @staticmethod
    def _matches_event(subscribed_events: list[str], event: str) -> bool:
        for pattern in subscribed_events:
            if pattern == "*" or pattern == event:
                return True
            if fnmatch.fnmatchcase(event, pattern):
                return True
        return False

    def _url_rejection_reason(self, url: str) -> Optional[str]:
        if not self.ssrf_protect:
            return None
        return webhook_url_rejection_reason(url, allowed_domains=self.allowed_domains)

    def create_webhook_service(self, account: str, data: WebhookCreateModel):
        """为指定账户创建 Webhook 订阅，签名密钥仅在创建响应返回。"""
        try:
            if not account:
                return response.error(
                    "Webhook.Create.Error",
                    "创建 Webhook 失败",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            reason = self._url_rejection_reason(data.url)
            if reason:
                return response.error(
                    "Webhook.Url.Invalid",
                    f"Webhook 回调地址不安全：{reason}",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            db = get_session()
            secret = data.secret or _generate_secret()
            created = DBWebhook().create_webhook_sql(
                db,
                name=data.name,
                description=data.description,
                owner_id=account,
                url=data.url,
                secret=secret,
                events=list(data.events),
                is_active=data.is_active,
            )
            if created.get("code") != 200:
                loguru.logger.warning("[WebhookService] create_webhook_service - 创建失败")
                return response.error(
                    "Webhook.Create.Error",
                    "创建 Webhook 失败",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            payload = dict(created["data"])
            payload["secret"] = secret
            loguru.logger.info(
                f"[WebhookService] create_webhook_service - 创建成功: "
                f"owner={Desensitization.text(account)}, webhook_id={payload['id']}"
            )
            return response.success("创建 Webhook 成功", payload)

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] create_webhook_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def list_webhooks_service(self, account: str):
        """列出指定账户下的全部 Webhook 元信息。"""
        try:
            db = get_session()
            result = DBWebhook().query_webhooks_sql(db, owner_id=account)
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            return response.success("获取 Webhook 列表成功", result.get("data") or [])

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] list_webhooks_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def get_webhook_service(self, account: str, webhook_id: int):
        """查询指定账户下的单个 Webhook 元信息。"""
        try:
            db = get_session()
            result = DBWebhook().query_webhook_sql(db, webhook_id=webhook_id, owner_id=account)
            if result.get("code") == 404:
                return response.error(
                    "Webhook.NotFound",
                    "Webhook 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            return response.success("获取 Webhook 成功", result["data"])

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] get_webhook_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def update_webhook_service(self, account: str, webhook_id: int, data: WebhookUpdateModel):
        """更新指定账户下的 Webhook 订阅字段。"""
        try:
            updates = data.model_dump(exclude_unset=True)
            if not updates:
                return response.error(
                    "Webhook.Update.Error",
                    "没有可更新的字段",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            if "url" in updates and updates["url"] is not None:
                reason = self._url_rejection_reason(updates["url"])
                if reason:
                    return response.error(
                        "Webhook.Url.Invalid",
                        f"Webhook 回调地址不安全：{reason}",
                        code=status.HTTP_400_BAD_REQUEST,
                    )

            db = get_session()
            result = DBWebhook().update_webhook_sql(
                db,
                owner_id=account,
                webhook_id=webhook_id,
                updates=updates,
            )
            if result.get("code") == 404:
                return response.error(
                    "Webhook.NotFound",
                    "Webhook 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Webhook.Update.Error",
                    "更新 Webhook 失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            loguru.logger.info(
                f"[WebhookService] update_webhook_service - 更新成功: "
                f"owner={Desensitization.text(account)}, webhook_id={webhook_id}"
            )
            return response.success("更新 Webhook 成功", result["data"])

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] update_webhook_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def delete_webhook_service(self, account: str, webhook_id: int):
        """删除指定账户下的 Webhook 及其投递记录。"""
        try:
            db = get_session()
            result = DBWebhook().delete_webhook_sql(db, owner_id=account, webhook_id=webhook_id)
            if result.get("code") == 404:
                return response.error(
                    "Webhook.NotFound",
                    "Webhook 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Webhook.Delete.Error",
                    "删除 Webhook 失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            loguru.logger.info(
                f"[WebhookService] delete_webhook_service - 删除成功: "
                f"owner={Desensitization.text(account)}, webhook_id={webhook_id}"
            )
            return response.success("删除 Webhook 成功", {"status": True})

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] delete_webhook_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def rotate_secret_service(self, account: str, webhook_id: int):
        """轮换 Webhook 签名密钥，新密钥仅在本次响应返回。"""
        try:
            secret = _generate_secret()
            db = get_session()
            result = DBWebhook().update_webhook_sql(
                db,
                owner_id=account,
                webhook_id=webhook_id,
                updates={"secret": secret},
            )
            if result.get("code") == 404:
                return response.error(
                    "Webhook.NotFound",
                    "Webhook 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Webhook.RotateSecret.Error",
                    "轮换 Webhook 密钥失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            loguru.logger.info(
                f"[WebhookService] rotate_secret_service - 轮换成功: "
                f"owner={Desensitization.text(account)}, webhook_id={webhook_id}"
            )
            return response.success(
                "轮换 Webhook 密钥成功",
                {"webhook_id": webhook_id, "secret": secret},
            )

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] rotate_secret_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    def list_deliveries_service(self, account: str, webhook_id: int, limit: int = 50):
        """列出指定账户下某个 Webhook 的最近投递记录。"""
        try:
            db = get_session()
            webhook = DBWebhook().query_webhook_sql(db, webhook_id=webhook_id, owner_id=account)
            if webhook.get("code") == 404:
                return response.error(
                    "Webhook.NotFound",
                    "Webhook 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if webhook.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            result = DBWebhookDelivery().query_deliveries_sql(db, webhook_id=webhook_id, limit=limit)
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )
            return response.success("获取 Webhook 投递记录成功", result.get("data") or [])

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] list_deliveries_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    async def test_webhook_service(self, account: str, webhook_id: int):
        """向指定 Webhook 发送一条 ``webhook.test`` 测试事件。"""
        try:
            db = get_session()
            result = DBWebhook().query_webhook_sql(
                db,
                webhook_id=webhook_id,
                owner_id=account,
                include_secret=True,
            )
            if result.get("code") == 404:
                return response.error(
                    "Webhook.NotFound",
                    "Webhook 不存在",
                    code=status.HTTP_404_NOT_FOUND,
                )
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            webhook = result["data"]
            now = int(time.time())
            payload = {
                "webhook_id": webhook_id,
                "webhook_name": webhook["name"],
                "message": "这是一条 Webhook 测试事件",
                "triggered_at": now,
            }
            delivery = DBWebhookDelivery().create_delivery_sql(
                db,
                webhook_id=webhook_id,
                event="webhook.test",
                payload=payload,
                created_at=now,
            )
            if delivery.get("code") != 200:
                return response.error(
                    "Webhook.Test.Error",
                    "创建测试投递记录失败",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            final_delivery = await self._deliver_webhook(
                db,
                webhook=webhook,
                delivery_id=delivery["data"]["id"],
                event="webhook.test",
                data=payload,
                timestamp=now,
            )
            return response.success(
                "发送 Webhook 测试事件完成",
                {
                    "status": final_delivery.get("status") == "success",
                    "delivery": final_delivery,
                },
            )

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] test_webhook_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    async def dispatch_event_service(self, event: str, data: Any = None, *, owner_id: Optional[str] = None):
        """向匹配的启用中 Webhook 分发事件，返回每个 Webhook 的投递结果。

        ``owner_id`` 为空时匹配所有账户的订阅，传入时只匹配该账户的订阅。
        """
        try:
            event_name = (event or "").strip() if isinstance(event, str) else ""
            if (
                not event_name
                or len(event_name) > 128
                or DISPATCH_EVENT_PATTERN.fullmatch(event_name) is None
            ):
                return response.error(
                    "Webhook.Event.Invalid",
                    "Webhook 事件名称非法",
                    code=status.HTTP_400_BAD_REQUEST,
                )

            db = get_session()
            result = DBWebhook().query_webhooks_sql(
                db,
                owner_id=owner_id,
                is_active=True,
                include_secret=True,
            )
            if result.get("code") != 200:
                return response.error(
                    "Internal Server Error",
                    "服务器内部错误",
                    code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                )

            webhooks = [
                item
                for item in result.get("data") or []
                if self._matches_event(item.get("events") or [], event_name)
            ]
            deliveries: list[dict] = []
            now = int(time.time())
            for webhook in webhooks:
                delivery = DBWebhookDelivery().create_delivery_sql(
                    db,
                    webhook_id=webhook["id"],
                    event=event_name,
                    payload=data,
                    created_at=now,
                )
                if delivery.get("code") != 200:
                    loguru.logger.warning(
                        "[WebhookService] dispatch_event_service - 创建投递记录失败: "
                        f"webhook_id={webhook['id']}"
                    )
                    return response.error(
                        "Webhook.Dispatch.Error",
                        "创建 Webhook 投递记录失败",
                        code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                    )

                final_delivery = await self._deliver_webhook(
                    db,
                    webhook=webhook,
                    delivery_id=delivery["data"]["id"],
                    event=event_name,
                    data=data,
                    timestamp=now,
                )
                deliveries.append(final_delivery)

            success_count = sum(1 for item in deliveries if item.get("status") == "success")
            failed_count = len(deliveries) - success_count
            loguru.logger.info(
                f"[WebhookService] dispatch_event_service - 分发完成: event={event_name}, "
                f"total={len(deliveries)}, success={success_count}, failed={failed_count}"
            )
            return response.success(
                "Webhook 事件分发完成",
                {
                    "event": event_name,
                    "total": len(deliveries),
                    "success": success_count,
                    "failed": failed_count,
                    "deliveries": deliveries,
                },
            )

        except HTTPException:
            raise
        except Exception as e:
            loguru.logger.exception(f"[WebhookService] dispatch_event_service - 异常: {e}")
            return response.error(
                "Internal Server Error",
                "服务器内部错误",
                code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

    async def _deliver_webhook(
        self,
        db,
        *,
        webhook: dict,
        delivery_id: int,
        event: str,
        data: Any,
        timestamp: int,
    ) -> dict:
        """执行单条 Webhook 投递（含重试），并回写投递记录。"""
        result = await self._sender.send(
            webhook["url"],
            event,
            data,
            secret=webhook.get("secret"),
            timestamp=timestamp,
            delivery_id=delivery_id,
        )
        final_status = result["status"]
        attempts = int(result.get("attempts") or 0)
        response_code = result.get("response_code")
        error_text = result.get("error")
        completed_at = int(time.time())
        updated = DBWebhookDelivery().update_delivery_sql(
            db,
            delivery_id=delivery_id,
            status=final_status,
            attempts=attempts,
            response_code=response_code,
            error=error_text,
            completed_at=completed_at,
        )
        if updated.get("code") != 200:
            loguru.logger.warning(
                f"[WebhookService] _deliver_webhook - 更新投递记录失败: delivery_id={delivery_id}"
            )
            return {
                "id": delivery_id,
                "webhook_id": webhook["id"],
                "event": event,
                "payload": data,
                "status": final_status,
                "attempts": attempts,
                "response_code": response_code,
                "error": error_text,
                "created_at": timestamp,
                "completed_at": completed_at,
            }

        log_method = loguru.logger.info if final_status == "success" else loguru.logger.warning
        log_method(
            f"[WebhookService] _deliver_webhook - 投递结束: webhook_id={webhook['id']}, "
            f"event={event}, delivery_id={delivery_id}, status={final_status}, "
            f"attempts={attempts}, response_code={response_code}"
        )
        return updated["data"]


__all__ = [
    "WebhookFormat",
    "WebhookSender",
    "WebhookService",
    "build_webhook_signature",
    "verify_webhook_signature",
]
