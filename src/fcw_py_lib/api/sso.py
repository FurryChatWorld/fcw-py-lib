from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from ..api_doc_responses import INTERNAL_ERROR
from ._services import sso_service
from ..settings import ACCESS_TOKEN_COOKIE, REFRESH_TOKEN_COOKIE
from ..models import (
    ApiErrorResponse,
    GetTokenModel,
    LogoutResponse,
    SidResponse,
    SsoCallbackResponse,
    SsoRefreshResponse,
)

router = APIRouter(prefix="/api/v1", tags=["sso"])


@router.get(
    "/sid",
    summary="获取 SSO 登录 sid",
    description=(
        "发起 OIDC 授权请求，返回 SSO 登录页所需的 `sid` 短链参数。\n\n"
        "行为细节：\n"
        "- 写入 HttpOnly Cookie `oauth_state`（10 分钟有效）\n"
        "- 若请求 Origin/Referer 命中 CORS 白名单，额外写入 `oauth_redirect` Cookie\n\n"
        "返回 data：`sid`。\n\n"
        "**业务错误码**：`SSO.GetSid.Error`(400)、`Internal Server Error`(500)"
    ),
    response_model=SidResponse,
    responses={
        400: {"model": ApiErrorResponse, "description": "state 创建失败或 sid 获取失败（SSO.GetSid.Error）"},
        **INTERNAL_ERROR,
    },
)
async def get_sid(request: Request):
    return await sso_service.get_sid_service(request=request)


@router.post(
    "/callback",
    summary="OIDC 授权码换取登录态",
    description=(
        "校验 state 与 Cookie 一致性，使用授权码兑换 token 并写入本地 access 表。\n\n"
        "行为细节：\n"
        "- 写入 HttpOnly `refresh_token` Cookie 与可读 `access_token` Cookie\n"
        "- 清理 `oauth_state` / `oauth_redirect` Cookie\n"
        "- 返回值不包含 refresh_token / id_token\n\n"
        "返回 data：`access_token` / `token_type` / `expires_in` / `scope` / `redirect_url`。\n\n"
        "**业务错误码**：`SSO.GetToken.Error`(400)、`Internal Server Error`(500)"
    ),
    response_model=SsoCallbackResponse,
    responses={
        400: {"model": ApiErrorResponse, "description": "state 不一致、授权码兑换或账户解析失败（SSO.GetToken.Error）"},
        **INTERNAL_ERROR,
    },
)
async def callback(data: GetTokenModel, request: Request):
    return await sso_service.get_token_service(state=data.state, code=data.code, request=request)


@router.post(
    "/logout",
    summary="退出登录",
    description=(
        "撤销 SSO 侧 access_token / refresh_token，并清理本地会话与登录 Cookie。\n\n"
        "返回 data：`status`（SSO 侧 token 是否全部撤销成功）。\n\n"
        "**业务错误码**：`SSO.Logout.Error`(400/403)、`Internal Server Error`(500)"
    ),
    response_model=LogoutResponse,
    responses={
        400: {"model": ApiErrorResponse, "description": "缺少 token 或无法查找 token（SSO.Logout.Error）"},
        403: {"model": ApiErrorResponse, "description": "本地撤销 token 失败（SSO.Logout.Error）"},
        **INTERNAL_ERROR,
    },
)
async def logout(request: Request):
    access_token = request.cookies.get(ACCESS_TOKEN_COOKIE)
    refresh_token = request.cookies.get(REFRESH_TOKEN_COOKIE)
    return await sso_service.logout_service(refresh_token=refresh_token, access_token=access_token)


@router.post(
    "/token/refresh",
    summary="刷新访问令牌（Cookie）",
    description=(
        "使用 Cookie 中的 refresh_token 刷新访问令牌，轮换 refresh_token 并更新本地 access 表。\n\n"
        "行为细节：\n"
        "- 成功时重写 `access_token` / `refresh_token` Cookie\n"
        "- 缺少 refresh_token 时返回 **裸 JSON** `{\"error\": \"No refresh token found\"}`（非统一响应包）\n\n"
        "返回 data：`access_token` / `token_type` / `expires_in` / `scope`。\n\n"
        "**业务错误码**：`SSO.GetToken.Error`(400)、`Internal Server Error`(500)"
    ),
    response_model=SsoRefreshResponse,
    responses={
        400: {"model": ApiErrorResponse, "description": "缺少 refresh_token（裸 {\"error\": ...}）或 token 刷新失败（SSO.GetToken.Error）"},
        **INTERNAL_ERROR,
    },
)
async def get_refresh_token(request: Request):
    refresh_token = request.cookies.get(REFRESH_TOKEN_COOKIE)
    if not refresh_token:
        return JSONResponse(content={"error": "No refresh token found"}, status_code=400)
    return await sso_service.get_token_refresh_service(refresh_token=refresh_token)
