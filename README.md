# fcw-py-lib

FCW 项目共用的 Python 基础包，提供 FastAPI 统一响应、MessagePack 编解码、日志、限流、数据库连接、校验工具等能力。对 FCW 旗下项目及其他使用者开源，采用 MIT 许可证。

- 仓库：<https://github.com/FurryChatWorld/fcw-py-lib>
- 包名：`fcw-py-lib`
- import 名：`fcw_py_lib`
- 版本：`0.6.1`
- 许可证：MIT（见 [LICENSE](LICENSE)）

## 版本说明

完整变更记录见 [CHANGELOG.md](CHANGELOG.md)。

- **v0.1.0**：核心能力（统一响应、MessagePack、日志、异常处理、HTTP 封装、校验工具、限流、数据库连接、通用模型）。
- **v0.2.0**：新增认证服务与路由：本地 JWT 校验、标准 OIDC 客户端、SSO 登录/回调/刷新/登出，以及对应的 `access`、`oidc_state` 数据表。
- **v0.2.3**：通用模型字段补充 `description`；新增同步 JSON 请求 `Requested.post_json_sync`；新增行政区划编码查询 `region_lookup`。
- **v0.2.4**：元数据发布，无运行时变更——新增 MIT 许可证（`LICENSE`，随 wheel/sdist 分发），打包元数据补充 `License-Expression: MIT` 与 `License-File`，移除 `Private :: Do Not Upload` 分类器，构建依赖提升至 `hatchling>=1.27`（PEP 639），安装文档改为按 tag 从 Git 安装。
- **v0.3.0**：新增通用 API Key 组件（`api_key` 表、`ApiKeyService`、`/api/v1/apikey` 管理路由与 `require_api_key` 鉴权依赖），支持 Key 哈希存储、`scopes` 权限范围、过期时间、归属隔离与撤销。
- **v0.4.0**：新增通用 Webhook 组件（`webhook` / `webhook_delivery` 表、`WebhookService`、`/api/v1/webhook` 管理路由），支持事件通配订阅、HMAC-SHA256 签名、失败重试、测试投递与投递记录查询。
- **v0.4.1**：将单文件 `fcw_py_lib.models` 拆分为 `models/` 包（按模块拆分请求模型，响应模型归入 `docs/`，公共约束归入 `_config.py`），保持 `from fcw_py_lib.models import ...` 兼容。
- **v0.5.0**：新增 422 错误脱敏处理器、`Requested.post` 的 `content` / `transport` 参数、`SsoService` 账户解析回调与 `create_sso_router` 自定义服务注入、Markdown 清洗白名单配置、`SecurityHeadersMiddleware` / `BodySizeLimitMiddleware` 与 `MAX_REQUEST_BODY_BYTES`；`sanitize_md_content` 默认移除 `class` / `id` / `style`，`COOKIE_SECURE` 空值按未配置处理，`DBAccess` / `DBOIDCState` 查询补充 `@use_writer`。
- **v0.6.0**：新增旧版 API Key 兼容组件（`api_keys` 表、`LegacyApiKeyService`、`fcw-ak-` 格式、SHA-256 与轮换）与 Webhook 兼容发送能力（`WebhookFormat`、`WebhookSender`、可配置头/载荷、SSRF 校验、域名白名单与固定 IP 传输层）。
- **v0.6.1**：API Key 与 Webhook 管理接口默认要求管理员登录态（账号须在 `ADMIN_PERMISSION_LIST` 中，非管理员返回 403 `API.Access.Denied`）。


## 安装

**本包未发布到 PyPI**，请从 GitHub 仓库按 tag 安装（`fcw-py-lib` 只是包名 / `import` 名，`pip install fcw-py-lib` 会失败）。

```bash
# 基础能力
pip install "fcw-py-lib @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.6.1"

# 按需安装可选依赖
pip install "fcw-py-lib[http] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.6.1"
pip install "fcw-py-lib[auth] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.6.1"  # 认证服务，自动包含 http + db
pip install "fcw-py-lib[db] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.6.1"
pip install "fcw-py-lib[all] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.6.1"
```

用 uv 的项目推荐写进 `pyproject.toml`，让 `uv.lock` 锁定 commit：

```toml
[project]
dependencies = ["fcw-py-lib[all]"]

[tool.uv.sources]
fcw-py-lib = { git = "https://github.com/FurryChatWorld/fcw-py-lib.git", rev = "v0.6.1" }
```

```bash
uv sync
```

也可以用 `uv add` 直接添加（会自动写入上面的 `[tool.uv.sources]`）：

```bash
uv add "fcw-py-lib[all] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.6.1"
```

约定：

- **始终按 tag 固定版本**（如 `@v0.6.1`），不要指向分支名；升级时改 tag 并重新生成 `uv.lock` / `requirements.txt`。
- 需要离线或内网构建时，可先 `uv build` 出 wheel，再用 `path` 源引用本地产物。
- 运行环境要求 Python >= 3.10。

## 包含模块

| 包内路径 | 原 `lib/` 文件 | 用途 |
|---|---|---|
| `fcw_py_lib.api_response` | `apiResponse.py` | 统一响应包 `ApiResponse` |
| `fcw_py_lib.deps` | `deps.py` | `is_msgpack` 请求判断 |
| `fcw_py_lib.msgpack_codec` | `msgpack_codec.py` | MessagePack / bytes 编解码 |
| `fcw_py_lib.auto_bytes` | `auto_bytes.py` | `@auto_bytes_response`、`HexBytes` |
| `fcw_py_lib.context` | `context.py` | trace_id 上下文与 loguru 配置 |
| `fcw_py_lib.exception_handlers` | `exception_handlers.py` | 422（含脱敏版）/ HTTPException 统一处理 |
| `fcw_py_lib.http` | `requests.py` | httpx 异步/同步请求封装 |
| `fcw_py_lib.jwt_auth` | `jwtAuth.py` | JWT 校验 |
| `fcw_py_lib.validators` | `validators.py` | 账号、密码、脱敏、Markdown、hex 工具 |
| `fcw_py_lib.region_lookup` | `region_lookup.py` | 行政区划名称 → GB/T 2260 编码 |
| `fcw_py_lib.middleware` | `middleware.py` | 限流、可信代理 IP、数据库 session、安全响应头与请求体上限中间件 |
| `fcw_py_lib.models` | `models/`（原 `models.py` 拆分） | 通用模型包：`common` / `sso` / `apikey` / `webhook` / `docs/` |
| `fcw_py_lib.api_doc_responses` | `api/_doc_responses.py` | OpenAPI 错误响应文档块 |
| `fcw_py_lib.settings` | `loadenv.py` | 环境变量读取（保持原变量名） |
| `fcw_py_lib.service.jwt` | `service/jwt.py` | 本地 access 表令牌校验 `JWTService` |
| `fcw_py_lib.service.oidc` | `service/oidc.py` | 标准 OIDC/OAuth2 客户端 `OIDCClientService` |
| `fcw_py_lib.service.sso` | `service/sso.py` | SSO 登录、回调、刷新、登出 `SsoService` |
| `fcw_py_lib.service.apikey` | `service/apikey.py` | API Key 生成（`fcw-{应用名}-ak-{随机字符串}`）、查询、撤销与校验 `ApiKeyService`；旧版 `api_keys` 表兼容服务 `LegacyApiKeyService` |
| `fcw_py_lib.service.webhook` | `service/webhook.py` | Webhook 订阅管理、事件分发、签名与投递 `WebhookService`；可配置格式与无数据库发送器 `WebhookFormat` / `WebhookSender` |
| `fcw_py_lib.webhook_guard` | `webhook_guard.py` | Webhook 回调 SSRF 防护、域名白名单、DNS 固定 IP 校验与 `PinnedIPTransport` |
| `fcw_py_lib.api.sso` | `api/sso.py` | SSO FastAPI 路由 `/api/v1/sid` 等 |
| `fcw_py_lib.api.apikey` | `api/apikey.py` | API Key 管理路由 `/api/v1/apikey` 与鉴权依赖 |
| `fcw_py_lib.api.webhook` | `api/webhook.py` | Webhook 管理路由 `/api/v1/webhook` |
| `fcw_py_lib.database.base` | `database/_base.py` | ORM Base |
| `fcw_py_lib.database.config` | `database/_config.py` | MySQL 读写分离、session、建表 |
| `fcw_py_lib.database.access` | `database/accessSQL.py` | `access` 表 `DBAccess` |
| `fcw_py_lib.database.apikey` | `database/apikey.py` | `api_key` 表 `DBApiKey` |
| `fcw_py_lib.database.legacy_apikey` | `database/legacy_apikey.py` | 旧版 `api_keys` 表 `DBLegacyApiKey` 与 `fcw-ak-` 工具函数 |
| `fcw_py_lib.database.webhook` | `database/webhook.py` | `webhook` / `webhook_delivery` 表 `DBWebhook` / `DBWebhookDelivery` |
| `fcw_py_lib.database.oidc` | `database/oidcSQL.py` | `oidc_state` 表 `DBOIDCState` |
| `fcw_py_lib.database` | `database/__init__.py` | 数据库公共导出 |

## 使用示例

```python
from fcw_py_lib.api_response import ApiResponse
from fcw_py_lib.middleware import RateLimitMiddleware, DatabaseSessionMiddleware
from fcw_py_lib.database import Base, create_tables, get_session
from fcw_py_lib.context import setup_logger
from fcw_py_lib.exception_handlers import (
    http_exception_handler,
    sanitized_validation_exception_handler,
    validation_exception_handler,
)
```

启动时初始化日志、注册异常处理：

```python
setup_logger()

# 默认 422 处理器保留旧行为；如需避免回显敏感输入，改用脱敏版本：
# app.add_exception_handler(RequestValidationError, sanitized_validation_exception_handler)
app.add_exception_handler(RequestValidationError, validation_exception_handler)
app.add_exception_handler(HTTPException, http_exception_handler)
app.add_middleware(DatabaseSessionMiddleware)
app.add_middleware(RateLimitMiddleware)
```

安全头与请求体上限中间件（按需启用）：

```python
from fcw_py_lib.middleware import BodySizeLimitMiddleware, SecurityHeadersMiddleware

app.add_middleware(BodySizeLimitMiddleware)  # 默认读取 MAX_REQUEST_BODY_BYTES，上限 1MB
app.add_middleware(SecurityHeadersMiddleware)  # https 下自动附加 HSTS
```

需要数据库时：

```python
app.add_event_handler("startup", create_tables)
```

`create_tables()` 会自动注册并创建 `access`、`oidc_state`、`api_key`、`api_keys`、`webhook`、`webhook_delivery` 六张表。

### 接入 SSO 路由（v0.2）

```python
from fcw_py_lib.api.sso import router as sso_router
from fcw_py_lib.api._services import jwt_service, sso_service

app.include_router(sso_router)
```

如需自定义账户解析逻辑或注入自定义 `SsoService`：

```python
from fcw_py_lib.api.sso import create_sso_router
from fcw_py_lib.service import SsoService

async def resolve_account(access_token: str, claims: dict) -> str:
    ...

custom_sso_service = SsoService(account_resolver=resolve_account)
app.include_router(create_sso_router(sso_service=custom_sso_service))
```

`COOKIE_SECURE` 为空或纯空白时视为未配置，由 `ENVIRONMENT` 决定 Cookie 是否启用 `Secure`（非本地开发环境默认启用）。`Tools.sanitize_md_content` 默认移除 `class` / `id` / `style`，如需放宽可传入 `allowed_attributes`。`Requested.post` 支持 `content` / `transport` 参数发送原始请求体或注入自定义 httpx 传输层。

提供以下接口（前缀 `/api/v1`）：

| 方法 | 路径 | 说明 |
|---|---|---|
| `GET` | `/sid` | 发起 OIDC 授权，返回登录页 `sid` |
| `POST` | `/callback` | 授权码兑换登录态 |
| `POST` | `/logout` | 撤销并登出 |
| `POST` | `/token/refresh` | 使用 Cookie 刷新访问令牌 |

在需要鉴权的接口中校验本地令牌：

```python
from fcw_py_lib.api._services import jwt_service

jwt_service.verify_token_service(access_token)
```

也可以直接使用服务类：

```python
from fcw_py_lib.service import ApiKeyService, JWTService, LegacyApiKeyService, OIDCClientService, SsoService, WebhookFormat, WebhookSender, WebhookService
from fcw_py_lib.database import DBAccess, DBApiKey, DBOIDCState, DBWebhook, DBWebhookDelivery
```

### API Key（v0.3.0）

#### 接入管理接口

```python
from fcw_py_lib.api.apikey import router as apikey_router

app.include_router(apikey_router)
```

提供以下接口（前缀 `/api/v1`，默认要求管理员本地 `access_token` Cookie / Bearer 鉴权：账号须在 `ADMIN_PERMISSION_LIST` 中，非管理员返回 403 `API.Access.Denied`）：

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/apikey` | 创建 API Key，完整明文 `key` 仅在本次响应返回一次 |
| `GET` | `/apikey` | 列出当前账户的 API Key 元信息 |
| `GET` | `/apikey/{key_id}` | 查看单个 API Key 元信息 |
| `POST` | `/apikey/{key_id}/revoke` | 撤销 API Key |

如果业务项目使用自己的登录态，可以在创建路由时注入账户解析依赖（自定义依赖需自行校验管理员身份）：

```python
from fcw_py_lib.api.apikey import create_apikey_router

app.include_router(create_apikey_router(owner_dependency=my_current_account))
```

#### 独立鉴权

```python
from fastapi import Depends
from fcw_py_lib.api.apikey import create_api_key_dependency, require_api_key

# 默认读取 X-API-Key，并兼容 Authorization: Bearer <key>
@app.get("/api/v1/items", dependencies=[Depends(require_api_key)])
async def list_items():
    ...

# 要求指定 scope，并在路由中拿到 Key 身份信息
require_read_key = create_api_key_dependency(required_scopes=["read"])

@app.get("/api/v1/profile")
async def profile(key_info: dict = Depends(require_read_key)):
    owner_id = key_info["owner_id"]
    ...
```

也可以不依赖 FastAPI，直接调用服务：

```python
from fcw_py_lib.api._services import api_key_service

info = api_key_service.verify_key_service(raw_key, required_scopes=["read"])
```

Key 格式为 `fcw-{应用名}-ak-{随机字符串}`，应用名默认取规范化后的 `CLIENT_ID`（例如 `FCW-MSG` → `msg`，生成 `fcw-msg-ak-...`），也可以通过环境变量 `API_KEY_APP_NAME` 或 `ApiKeyService(app_name=...)` 显式指定，避免多个 FCW 应用生成的 Key 无法区分。

Key 校验错误码：`ApiKey.Missing`、`ApiKey.Invalid`、`ApiKey.Revoked`、`ApiKey.Disabled`、`ApiKey.Expired`（401），`ApiKey.ScopeDenied`（403）。

#### 旧版 `api_keys` 表兼容（v0.6.0）

已使用 `api_keys` 表（`key_hash` / `key_prefix` / `account` / `rotated_at` / `expired_at`）与 `fcw-ak-{随机串}` + SHA-256 摘要格式的存量项目，可直接复用 `LegacyApiKeyService`，无需迁移存量数据：

```python
from fcw_py_lib.service import LegacyApiKeyService

service = LegacyApiKeyService()
created = service.create_api_key_service("alice", name="默认", expired_at=None)
raw_key = created.data["api_key"]          # 仅本次返回明文
info = service.verify_api_key_service(raw_key)  # {"id": ..., "account": "alice", ...}
rotated = service.rotate_api_key_service(created.data["id"], "alice")
```

- 兼容 `fcw-ak-` 明文格式、12 位展示前缀、SHA-256 摘要落库、`rotate` 覆盖同一条记录并更新 `rotated_at`。
- 兼容原有错误码：`APIKey.Create.ExpiredAt.Invalid`（400）、`APIKey.Create.Failure` / `APIKey.List.Error` / `APIKey.Revoke.Failure` / `APIKey.Rotate.Failure`（500）、`APIKey.Revoke.NotFound` / `APIKey.Rotate.NotFound`（404）、`APIKey.Rotate.Expired`（400）、`APIKey.Verify.Missing` / `APIKey.Verify.Failure` / `APIKey.Verify.Expired`（401）。
- 兼容 `account` 归属隔离、过期时间校验与 `last_used_at` 更新。

### Webhook（v0.4.0）

#### 接入管理接口

```python
from fcw_py_lib.api.webhook import router as webhook_router

app.include_router(webhook_router)
```

提供以下接口（前缀 `/api/v1`，默认要求管理员本地 `access_token` Cookie / Bearer 鉴权：账号须在 `ADMIN_PERMISSION_LIST` 中，非管理员返回 403 `API.Access.Denied`）：

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/webhook` | 创建 Webhook 订阅，签名密钥仅创建时返回 |
| `GET` | `/webhook` | 列出当前账户的 Webhook 订阅（不含密钥） |
| `GET` | `/webhook/{webhook_id}` | 查看单个 Webhook 订阅 |
| `PATCH` | `/webhook/{webhook_id}` | 更新名称、备注、回调地址、订阅事件或启用状态 |
| `DELETE` | `/webhook/{webhook_id}` | 删除 Webhook 及其投递记录 |
| `POST` | `/webhook/{webhook_id}/secret/rotate` | 轮换签名密钥，新密钥仅本次返回 |
| `GET` | `/webhook/{webhook_id}/deliveries` | 查看最近投递记录，支持 `limit`（1-200） |
| `POST` | `/webhook/{webhook_id}/test` | 发送 `webhook.test` 测试事件 |

自定义账户解析依赖（自定义依赖需自行校验管理员身份）：

```python
from fcw_py_lib.api.webhook import create_webhook_router

app.include_router(create_webhook_router(owner_dependency=my_current_account))
```

订阅事件支持通配模式：`*` 匹配全部事件，`message.*` 匹配 `message.created` 等前缀事件。`secret` 不传时自动生成 `whsec_` 前缀密钥；密钥仅创建/轮换响应返回，列表与详情不返回。管理接口不暴露业务事件分发，业务代码应通过服务单例触发。

#### 分发事件

```python
from fcw_py_lib.api._services import webhook_service

result = await webhook_service.dispatch_event_service(
    "message.created",
    {"message_id": 123, "channel_id": 456},
    # owner_id=None 匹配全部账户的订阅；传入账户 ID 时只匹配该账户
)
```

投递请求体为 JSON 信封：

```json
{"event": "message.created", "created_at": 1735000000, "data": {"message_id": 123}}
```

请求头包含：

- `X-FCW-Event`：事件名称
- `X-FCW-Timestamp`：签名时间戳（Unix 秒）
- `X-FCW-Delivery`：本次投递记录 ID
- `X-FCW-Signature`：`sha256=<hex>`，对 `{timestamp}.{原始请求体}` 使用 HMAC-SHA256 计算

默认最多尝试 3 次，408 / 429 / 5xx 与网络错误按指数退避重试，其余 4xx 直接失败；每次投递（含重试与结果）都写入 `webhook_delivery` 表。接收方可校验签名与时间窗：

```python
from fcw_py_lib.service.webhook import verify_webhook_signature

body = await request.body()  # 必须使用原始请求体
ok = verify_webhook_signature(
    secret,
    body,
    request.headers.get("X-FCW-Signature", ""),
    request.headers.get("X-FCW-Timestamp", ""),
)
```

签名校验默认要求时间戳在 `WEBHOOK_SIGNATURE_TOLERANCE`（默认 300 秒）内，超时或签名不匹配返回 `False`。签名密钥需以明文保存在数据库中用于计算签名，请保护数据库访问权限。

#### 直接调用服务

```python
from fcw_py_lib.service import WebhookService

webhook_service = WebhookService(timeout=10, max_attempts=3, retry_backoff=0.5)
```

Webhook 错误码：`Webhook.NotFound`（404）、`Webhook.Create.Error` / `Webhook.Event.Invalid`（400）、`Webhook.Update.Error` / `Webhook.Delete.Error` / `Webhook.RotateSecret.Error` / `Webhook.Test.Error` / `Webhook.Dispatch.Error`（500）。

#### 自定义格式、SSRF 防护与独立发送（v0.6.0）

不依赖 `webhook` 订阅表（如应用级回调配置）时，可直接使用 `WebhookSender`；通过 `WebhookFormat` 兼容既有请求头与载荷约定（例如 `X-UGC-*` 头与 `timestamp` 字段）：

```python
from fcw_py_lib.service import WebhookFormat, WebhookSender

sender = WebhookSender(
    timeout=5,
    max_attempts=2,
    format=WebhookFormat(
        signature_header="X-UGC-Signature",
        timestamp_header="X-UGC-Timestamp",
        event_header="X-UGC-Event",
        delivery_header=None,
        signature_prefix="sha256=",
        timestamp_field="timestamp",
        user_agent=None,
    ),
    ssrf_protect=True,          # 发送前校验并固定 DNS 解析结果
    retry_all_failures=True,    # 任意失败均重试
    body_keyword="content",     # 使用原始请求体发送；默认 "data" 保持旧行为
)
result = await sender.send(url, "image.status.changed", {"fid": "x"}, secret=secret)
```

`WebhookService` 同样接受 `webhook_format` / `ssrf_protect` / `allowed_domains` / `retry_all_failures` / `body_keyword` 参数，默认值保持原有行为。SSRF 防护工具位于 `fcw_py_lib.webhook_guard`，配置时与发送时均可调用 `resolve_webhook_target` / `webhook_url_rejection_reason`，支持 `WEBHOOK_ALLOWED_DOMAINS` 域名后缀白名单、私网/环回/链路本地/保留/CGNAT/IPv4-mapped IPv6 拒绝与 `PinnedIPTransport` 固定 IP 投递。

### 行政区划搜索（v0.2.3）

把用户输入的地区名称解析为 `location` 编码前缀，便于按地区做模糊匹配：

```python
from fcw_py_lib.region_lookup import resolve_region_prefix

resolve_region_prefix("广东省")  # "440"     省级返回 3 位前缀，可匹配下辖城市
resolve_region_prefix("佛山市")  # "440600"
resolve_region_prefix("海淀区")  # "110108"
resolve_region_prefix("火星市")  # None
```

数据覆盖省、地级市、区县三级（共 3200 余条），来源为国家统计局区划代码，已剔除开发区等非 GB/T 2260 扩展码。

## 环境变量

环境变量名称与原 `lib/loadenv.py` 保持一致，现有项目可以平滑迁移：

- 状态：`ENVIRONMENT`
- 数据库：`SQL_USERNAME`、`SQL_PASSWORD`、`SQL_DATABASE`、`SQL_ENGINE`、`DBPOOL`
- 限流：`RATE_LIMIT_WINDOW`、`RATE_LIMIT_MAX`、`TRUSTED_PROXIES`
- 请求体上限：`MAX_REQUEST_BODY_BYTES`（可选，默认 `1048576`，非法或非正数回退默认值）
- 日志：`LOG_ADDRESS`
- 邮件：`EMAIL_DOMAIN`
- CORS：`ALLOW_ORIGINS`
- Cookie：`COOKIE_PREFIX`、`ROOT_DOMAIN`、`COOKIE_SECURE`
- SSO/OIDC：`SSO_URL`、`REDIRECT_URL`、`CALLBACK_URL`、`OIDC_ISSUER`、`OIDC_SCOPE`、`OIDC_INTROSPECT_CACHE_TTL`
- API Key：`API_KEY_APP_NAME`（可选，未设置时使用 `CLIENT_ID`）
- Webhook：`WEBHOOK_TIMEOUT`、`WEBHOOK_MAX_ATTEMPTS`、`WEBHOOK_RETRY_BACKOFF`、`WEBHOOK_SIGNATURE_TOLERANCE`、`WEBHOOK_ALLOWED_DOMAINS`（可选，逗号分隔的域名后缀白名单）
- 管理：`ADMIN_PERMISSION_LIST`（API Key / Webhook 管理接口要求账号在此名单中）
- COS：`TENCENT_SECRET_ID`、`TENCENT_SECRET_KEY`、`TENCENT_COS_REGION`、`TENCENT_COS_BUCKET`、`COS_URL` 等

`fcw_py_lib.settings` 不会在导入时强制校验，建议在应用启动阶段调用：

```python
from fcw_py_lib.settings import check_env_vars, docs_enabled

check_env_vars()  # 旧项目默认校验；不需要 COS 时传 require_cos=False
```

## 与 `lib/` 的迁移对应关系

```python
# 旧
from lib.apiResponse import ApiResponse
from lib.loadenv import DBPOOL
from lib.database._config import get_session

# 新
from fcw_py_lib.api_response import ApiResponse
from fcw_py_lib.settings import DBPOOL
from fcw_py_lib.database.config import get_session
```

认证相关（v0.2）：

```python
# 旧
from lib.database.accessSQL import DBAccess
from lib.database.oidcSQL import DBOIDCState
from lib.service.jwt import JWTService
from lib.service.oidc import oidc_service
from lib.service.sso import SsoService
from lib.api.sso import router

# 新
from fcw_py_lib.database.access import DBAccess
from fcw_py_lib.database.oidc import DBOIDCState
from fcw_py_lib.service.jwt import JWTService
from fcw_py_lib.service.oidc import oidc_service
from fcw_py_lib.service.sso import SsoService
from fcw_py_lib.api.sso import router
```


## 开发

```bash
uv sync --all-extras
uv run pytest
uv build
```

## 许可证

本项目采用 [MIT 许可证](LICENSE)：

```text
MIT License

Copyright (c) 2026 FurryChatWorld
```

在遵守 MIT 许可证（保留版权声明与许可声明）的前提下，可自由使用、修改、分发与商用。仓库中的行政区划编码数据来源于国家统计局公开区划代码，作为本项目的配套数据一并提供。
