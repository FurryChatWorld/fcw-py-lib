import logging
from typing import Any, Optional, Tuple

import httpx

logger = logging.getLogger("fcw_py_lib.http")


class Requested:
    """httpx 异步/同步请求封装，统一返回解析后的 JSON 或错误结构。"""

    @staticmethod
    async def post(
        url: str,
        *,
        json: Any = None,
        data: Any = None,
        content: Any = None,
        files: Optional[dict] = None,
        params: Optional[dict] = None,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
        timeout: float = 30.0,
        follow_redirects: bool = False,
        verify: bool = True,
        proxy: Optional[str] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
        return_response: bool = False,
    ):
        """封装的异步 POST 请求。

        ``content`` 用于发送原始字节/字符串请求体（如 Webhook 签名场景），
        与 ``json`` / ``data`` 互斥；``transport`` 可注入自定义 httpx 传输层
        （如固定连接 IP 的 SSRF 防护传输层），提供时不再传递 ``verify`` / ``proxy``。
        """
        if json is not None and data is not None:
            raise ValueError("`json` and `data` can not be both provided")
        if content is not None and (json is not None or data is not None):
            raise ValueError("`content` can not be used with `json` or `data`")

        try:
            client_kwargs: dict[str, Any] = {
                "timeout": timeout,
                "follow_redirects": follow_redirects,
            }
            if transport is not None:
                client_kwargs["transport"] = transport
            else:
                client_kwargs["verify"] = verify
                client_kwargs["proxy"] = proxy

            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.post(
                    url,
                    json=json,
                    data=data,
                    content=content,
                    files=files,
                    params=params,
                    headers=headers,
                    cookies=cookies,
                )
        except httpx.TimeoutException:
            logger.exception("POST request timed out: %s", url)
            return {"status_code": 504, "message": "Request timed out"}
        except httpx.HTTPError as exc:
            logger.exception("POST request failed: %s error=%s", url, exc)
            return {"status_code": 502, "message": f"Request failed: {exc}"}

        if return_response:
            return response
        return Requested._parse_response(response)

    @staticmethod
    async def get(
        url: str,
        *,
        params: Optional[dict] = None,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
        timeout: float = 30.0,
        follow_redirects: bool = False,
        verify: bool = True,
        proxy: Optional[str] = None,
    ):
        try:
            async with httpx.AsyncClient(
                timeout=timeout,
                follow_redirects=follow_redirects,
                verify=verify,
                proxy=proxy,
            ) as client:
                response = await client.get(
                    url,
                    params=params,
                    headers=headers,
                    cookies=cookies,
                )
        except httpx.TimeoutException:
            logger.exception("GET request timed out: %s", url)
            return {"status_code": 504, "message": "Request timed out"}
        except httpx.HTTPError as exc:
            logger.exception("GET request failed: %s error=%s", url, exc)
            return {"status_code": 502, "message": f"Request failed: {exc}"}

        return Requested._parse_response(response)

    @staticmethod
    async def get_redirect(
        url: str,
        *,
        params: Optional[dict] = None,
        headers: Optional[dict] = None,
        timeout: float = 30.0,
        verify: bool = True,
        proxy: Optional[str] = None,
    ) -> httpx.Response:
        """发起不跟随重定向的 GET 请求，返回原始响应（用于 OIDC 授权端点）。"""
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            verify=verify,
            proxy=proxy,
        ) as client:
            return await client.get(url, params=params, headers=headers)

    @staticmethod
    async def post_form(
        url: str,
        *,
        data: Optional[dict] = None,
        headers: Optional[dict] = None,
        cookies: Optional[dict] = None,
        auth: Optional[Tuple[str, str]] = None,
        timeout: float = 30.0,
        verify: bool = True,
        proxy: Optional[str] = None,
    ):
        """表单请求（OAuth2/OIDC 标准端点）。"""
        async with httpx.AsyncClient(
            timeout=timeout,
            follow_redirects=False,
            verify=verify,
            proxy=proxy,
        ) as client:
            response = await client.post(
                url,
                data=data,
                headers=headers,
                cookies=cookies,
                auth=auth,
            )

        if response.is_success:
            try:
                return response.json()
            except (ValueError, TypeError):
                return {}

        return Requested._form_error(response)

    @staticmethod
    def post_form_sync(
        url: str,
        *,
        data: Optional[dict] = None,
        auth: Optional[Tuple[str, str]] = None,
        timeout: float = 5.0,
    ):
        """同步表单请求（用于同步鉴权链路，如 token introspection）。"""
        with httpx.Client() as client:
            response = client.post(url, data=data, auth=auth, timeout=timeout)

        if response.is_success:
            try:
                return response.json()
            except (ValueError, TypeError):
                return {}

        return Requested._form_error(response)

    @staticmethod
    def post_json_sync(
        url: str,
        *,
        json: Any = None,
        headers: Optional[dict] = None,
        timeout: float = 5.0,
        verify: bool = True,
    ):
        """同步 JSON 请求（用于同步链路上的服务间调用，如预签名、清单推送）。

        返回值与 :meth:`post` 一致：成功为解析后的响应体，失败为
        ``{"status_code": ..., "message": ...}``。
        """
        with httpx.Client(verify=verify) as client:
            response = client.post(url, json=json, headers=headers, timeout=timeout)

        return Requested._parse_response(response)

    @staticmethod
    def _form_error(response: httpx.Response) -> dict:
        """解析 OAuth2/OIDC 错误响应（RFC 6749 error / error_description）。"""
        try:
            body = response.json()
        except (ValueError, TypeError):
            body = {}

        return {
            "status_code": response.status_code,
            "error": body.get("error") if isinstance(body, dict) else None,
            "message": (body.get("error_description") or body.get("message") or response.text)
            if isinstance(body, dict)
            else response.text,
        }

    @staticmethod
    def _parse_response(response: httpx.Response):
        """统一解析响应：成功返回解析后的 JSON，失败返回结构化的错误信息。"""
        try:
            body = response.json()
        except (ValueError, TypeError):
            body = response.text

        if response.is_success:
            return body

        message = body.get("message") if isinstance(body, dict) else None
        if not message and isinstance(body, dict):
            # 兼容 FastAPI 风格错误包 {"detail": {code, message}} 与
            # {"detail": "..."}，避免调用方只能拿到笼统的 "Request failed"
            detail = body.get("detail")
            if isinstance(detail, dict):
                message = detail.get("message")
            elif isinstance(detail, str):
                message = detail
        if not message and isinstance(body, str):
            message = body
        return {
            "status_code": response.status_code,
            "message": message or "Request failed",
        }


__all__ = ["Requested"]
