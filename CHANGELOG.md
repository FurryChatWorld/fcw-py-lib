# Changelog

本文件记录本项目的所有重要变更。

格式遵循 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.1.0/)，版本号遵循[语义化版本](https://semver.org/lang/zh-CN/)。版本按倒序排列，最新版本在最上方；每个版本的条目分为「新增」「变更」「修复」「安全」四组。若包含破坏性变更，会在对应版本最上方单独成段，写明影响范围、需要同步修改的调用方、升级步骤与回滚方式。

## [0.6.1] - 2026-12-27

### 破坏性变更

#### API Key / Webhook 管理接口要求管理员身份

- **影响范围**：`/api/v1/apikey*` 与 `/api/v1/webhook*` 管理接口默认鉴权从“任意有效登录态”收紧为“管理员登录态”：本地 `access_token`（Cookie 或 `Authorization: Bearer`）对应账号必须在 `ADMIN_PERMISSION_LIST` 中，非管理员请求返回 `403 API.Access.Denied`；未携带、无效、过期令牌的错误行为保持不变。显式传入自定义 `owner_dependency` 的路由仍由调用方自定义依赖负责鉴权。
- **需要同步修改的调用方**：使用默认路由并以普通用户令牌调用 API Key / Webhook 管理接口的前端、脚本或其他后端需改用管理员账号令牌；部署配置需确保 `ADMIN_PERMISSION_LIST` 包含允许管理 API Key / Webhook 的账号。自定义 `owner_dependency` 的调用方无需修改接口路径，但需确认自定义依赖已校验管理员身份。
- **升级步骤**：升级依赖至 `v0.6.1` 并重新同步锁文件；检查并配置 `ADMIN_PERMISSION_LIST` 环境变量；使用管理员账号验证管理接口返回 200，使用普通账号验证返回 403；如使用自定义 `owner_dependency`，确认其包含管理员校验。
- **回滚方式**：回退依赖版本至 `v0.6.0` 并重新同步锁文件即可恢复旧行为；本次无数据库结构或数据变更。

### 变更

- `fcw_py_lib.api.apikey` 新增 `get_current_admin_account`：在本地 `access_token` 校验通过后继续校验账号位于 `ADMIN_PERMISSION_LIST`，否则返回 403 `API.Access.Denied`；`create_apikey_router` 与 `create_webhook_router` 的默认 `owner_dependency` 切换为该依赖，`get_current_account` 保留以兼容显式引用。
- API Key 与 Webhook 管理接口的 OpenAPI 响应文档补充 403 `API.Access.Denied`，错误码说明同步更新。
- 项目版本号同步至 `0.6.1`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`），并将 `README.md` 安装示例 tag 同步至 `v0.6.1`。
- 更新 `README.md`：说明 API Key / Webhook 管理接口默认要求管理员登录态，以及自定义 `owner_dependency` 需自行校验管理员身份。

### 修复

- 修复 API Key 与 Webhook 管理接口仅校验登录态、未校验管理员身份的问题，`tests/test_api_apikey.py` 与 `tests/test_api_webhook.py` 补充管理员放行、普通用户 403、缺失/无效令牌 401 与动态管理员名单测试。

### 安全

- API Key / Webhook 管理接口收紧为管理员身份鉴权，非 `ADMIN_PERMISSION_LIST` 账号无法再管理 API Key 与 Webhook 订阅。

## [0.6.0] - 2026-12-26

### 新增

- 新增旧版 API Key 兼容组件：`fcw_py_lib.database.legacy_apikey` 提供 `api_keys` 表模型 `DBLegacyApiKey`、`LegacyApiKeyModel` 及 `generate_api_key` / `hash_api_key` / `api_key_display_prefix` 工具函数，保持 `fcw-ak-` 明文格式、12 位展示前缀与 SHA-256 摘要落库；`LegacyApiKeyService` 提供创建、列表、撤销、轮换与 `X-API-Key` 校验，保持旧版 `account` 归属隔离、过期校验、`last_used_at` 更新与既有错误码（`APIKey.Create.*` / `APIKey.List.Error` / `APIKey.Revoke.*` / `APIKey.Rotate.*` / `APIKey.Verify.*`）。
- `WebhookFormat` 与 `WebhookSender` 新增无数据库依赖的 Webhook 发送能力：支持自定义签名头、时间戳头、事件头、投递头、签名前缀、时间戳字段、User-Agent 与载荷构造器，可注入 `body_keyword`（`data` 默认 / `content` 原始请求体）、重试策略与全失败重试；`WebhookService` 同步接受 `webhook_format` / `ssrf_protect` / `allowed_domains` / `retry_all_failures` / `body_keyword`，默认行为保持兼容。
- 新增 `fcw_py_lib.webhook_guard` SSRF 防护工具：`resolve_webhook_target` / `webhook_url_rejection_reason` 校验协议、userinfo、域名后缀白名单与 DNS 解析结果（拒绝私网/环回/链路本地/保留/组播/CGNAT/IPv4-mapped IPv6，DNS 失败 fail-closed），`PinnedIPTransport` / `build_pinned_transport` 将连接固定到校验通过的 IP，同时保留 Host/SNI/证书校验并支持 `fallback_ips`。
- `fcw_py_lib.settings` 新增可选环境变量 `WEBHOOK_ALLOWED_DOMAINS`（逗号分隔的域名后缀白名单，默认空表示不限域名但仍拒绝内网地址）。
- 新增测试 `tests/test_database_legacy_apikey.py`、`tests/test_service_legacy_apikey.py`、`tests/test_webhook_guard.py`、`tests/test_service_webhook_sender.py`，覆盖旧版 API Key DAO/服务/轮换/过期/错误码，以及自定义 Webhook 格式、签名、SSRF 校验、域名白名单、固定 IP 传输与重试策略。

### 变更

- `build_webhook_signature` / `verify_webhook_signature` 新增可选 `prefix` 参数（默认 `sha256=`），保持既有调用兼容。
- 项目版本号同步至 `0.6.0`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。
- 更新 `README.md`：补充 v0.6.0 版本说明、旧版 API Key 接入、自定义 Webhook 格式与 SSRF 防护文档、`WEBHOOK_ALLOWED_DOMAINS` 环境变量，并将安装示例 tag 同步至 `v0.6.0`。

### 安全

- Webhook 发送器可选启用 SSRF 防护，配置与发送阶段均校验回调地址，发送前只解析一次 DNS 并固定连接已校验 IP，防止内网访问与 DNS rebinding；支持域名后缀白名单。

## [0.5.0] - 2026-12-26

### 新增

- `Requested.post` 新增可选参数 `content` 与 `transport`：`content` 用于发送原始请求体并与 `json` / `data` 互斥；`transport` 可注入自定义 httpx 传输层（如固定连接 IP 的 SSRF 防护传输层），提供时不再传递 `verify` / `proxy`，`return_response=True` 行为保持兼容。
- `fcw_py_lib.exception_handlers` 新增 `create_validation_exception_handler(sanitize=...)` 工厂与预构建的 `sanitized_validation_exception_handler`：脱敏模式只返回 `loc` / `msg` / `type`，不回显 `input` / `ctx`，避免令牌、密钥等敏感输入进入响应体与日志；默认 `validation_exception_handler` 保持旧行为。
- `Tools.sanitize_md_content` 新增 `allowed_tags` / `allowed_attributes` / `allowed_protocols` 可选参数，支持按业务覆盖清洗白名单。
- `SsoService` 新增构造参数 `account_resolver`，支持同步或异步回调 `(access_token, claims) -> str`，用于替换默认账户解析逻辑（如优先读取 `account` 字段或异步调用 introspection）。
- `fcw_py_lib.api.sso` 新增 `create_sso_router(sso_service=..., prefix=..., tags=...)`，可注入自定义 `SsoService` 实例；模块级 `router` 与共享单例 `sso_service` 保持兼容。
- `fcw_py_lib.middleware` 新增 `SecurityHeadersMiddleware` 与 `BodySizeLimitMiddleware`：前者默认注入 `X-Content-Type-Options` / `X-Frame-Options` / `Referrer-Policy` / `Cache-Control` 并在 https 下附加 HSTS，支持覆盖 `headers` 与关闭 `hsts`；后者按 `Content-Length` 与实际分块读取字节限制请求体，超限返回 413，支持 `max_bytes` / `status_code` / `response_body` 配置。
- `fcw_py_lib.settings` 新增 `MAX_REQUEST_BODY_BYTES`（可选环境变量，默认 1MB；非法或非正数回退默认值），供 `BodySizeLimitMiddleware` 默认读取。

### 变更

- `Tools.sanitize_md_content` 默认白名单收紧：移除通配属性 `class` / `id` / `style`，保持脚本与事件属性过滤，降低存储型 XSS 风险；需要保留这些属性的调用方需显式传入 `allowed_attributes`。
- `COOKIE_SECURE` 为空字符串或纯空白时视为未配置，改为由 `ENVIRONMENT` 决定是否启用 Secure Cookie（非 `dev` / `development` / `local` 环境默认启用）。
- 项目版本号同步至 `0.5.0`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。
- 更新 `README.md`：补充 v0.5.0 版本说明、自定义 SSO 路由 / 账户解析回调、422 脱敏处理器、安全头与请求体上限中间件、`MAX_REQUEST_BODY_BYTES` 环境变量文档，并将安装示例 tag 同步至 `v0.5.0`。

### 修复

- `DBAccess.query_access_sql` 与 `DBOIDCState.query_state_sql` 补充 `@use_writer`，确保读写分离场景下查询走 writer，避免读副本延迟导致的一致性/登录态问题。

### 安全

- 提供可选的 422 校验错误脱敏处理器，防止敏感请求字段被回显；`sanitize_md_content` 默认不再保留 `class` / `id` / `style` 属性。

## [0.4.1] - 2026-12-25

### 变更

- 将单文件 `fcw_py_lib.models` 拆分为 `models/` 包：`common.py`（响应包与错误模型）、`sso.py` / `apikey.py` / `webhook.py`（各模块请求模型）、`_config.py`（公共校验约束）、`docs/`（各模块响应模型与 Envelope 响应别名）；`models/__init__.py` 继续统一再导出全部公开名称，现有 `from fcw_py_lib.models import ...` 导入方式保持兼容。
- 项目版本号同步至 `0.4.1`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。
- 更新 `README.md` 与 `AGENTS.md` 的模型目录说明，并将安装示例 tag 同步至 `v0.4.1`；`tests/test_models.py` 补充模型包与子模块再导出测试。

## [0.4.0] - 2026-12-25

### 新增

- 新增 Webhook 数据表 `webhook` / `webhook_delivery` 与 DAO `DBWebhook` / `DBWebhookDelivery`（`fcw_py_lib.database.webhook`）：保存订阅名称、归属 `owner_id`、回调地址、签名密钥、订阅事件、启用状态与创建/更新时间，以及投递事件、载荷、状态、尝试次数、响应码、错误与完成时间；提供创建、查询、列表、更新、删除（级联清理投递记录）与投递记录写入/更新/分页查询，并注册到 `create_tables()` 与 `fcw_py_lib.database` 导出。
- 新增 `WebhookService`（`fcw_py_lib.service.webhook`）与共享单例 `webhook_service`：支持创建（密钥 `whsec_` 前缀仅创建时返回）、列表/详情/更新/删除、密钥轮换、测试事件、投递记录查询，以及 `dispatch_event_service(event, data, owner_id=...)` 事件分发；订阅事件支持 `*` 与 `message.*` 等通配模式，默认按 3 次尝试、指数退避重试（408/429/5xx/网络错误可重试，其余 4xx 直接失败）。
- 新增 Webhook 签名与校验工具 `build_webhook_signature` / `verify_webhook_signature`：使用 HMAC-SHA256 对 `{timestamp}.{raw_body}` 签名，通过 `X-FCW-Signature`（`sha256=...`）、`X-FCW-Timestamp`、`X-FCW-Event`、`X-FCW-Delivery` 请求头投递，并默认按 300 秒时间窗防重放。
- 新增 Webhook 管理路由（`fcw_py_lib.api.webhook`）：提供 `POST /api/v1/webhook`、`GET /api/v1/webhook`、`GET /api/v1/webhook/{webhook_id}`、`PATCH /api/v1/webhook/{webhook_id}`、`DELETE /api/v1/webhook/{webhook_id}`、`POST /api/v1/webhook/{webhook_id}/secret/rotate`、`GET /api/v1/webhook/{webhook_id}/deliveries`、`POST /api/v1/webhook/{webhook_id}/test`；默认复用本地 `access_token` 解析当前账户，支持通过 `create_webhook_router(owner_dependency=...)` 替换账户解析依赖。
- 新增 Webhook 请求/响应模型与响应别名：`WebhookCreateModel`、`WebhookUpdateModel`、`WebhookData`、`WebhookCreatedData`、`WebhookSecretData`、`WebhookDeleteData`、`WebhookDeliveryData`、`WebhookTestData`、`WebhookDispatchData` 及各接口响应模型；新增错误码 `Webhook.NotFound`(404)、`Webhook.Create.Error` / `Webhook.Event.Invalid`(400)，以及 `Webhook.Update.Error` / `Webhook.Delete.Error` / `Webhook.RotateSecret.Error` / `Webhook.Test.Error` / `Webhook.Dispatch.Error`(500)。
- `Requested.post` 新增可选参数 `return_response=True`，可直接返回原始 `httpx.Response` 以获取 Webhook 投递的真实 HTTP 状态码；默认行为保持不变。
- 新增测试 `tests/test_database_webhook.py`、`tests/test_service_webhook.py`、`tests/test_api_webhook.py`，覆盖 DAO、签名校验、事件分发、通配匹配、重试/失败记录、测试投递、管理路由、参数校验与归属隔离；`tests/test_http.py` 补充原始响应返回测试。

### 变更

- 新增可选环境变量 `WEBHOOK_TIMEOUT`（默认 10 秒）、`WEBHOOK_MAX_ATTEMPTS`（默认 3）、`WEBHOOK_RETRY_BACKOFF`（默认 0.5 秒）、`WEBHOOK_SIGNATURE_TOLERANCE`（默认 300 秒）。
- 项目版本号同步至 `0.4.0`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。
- 更新 `README.md`：补充 v0.4.0 版本说明、Webhook 模块列表、接入与签名校验文档、环境变量说明，并将安装示例 tag 同步至 `v0.4.0`。

## [0.3.0] - 2026-12-24

### 新增

- 新增通用 API Key 数据表 `api_key` 与 `DBApiKey`（`fcw_py_lib.database.apikey`）：保存名称、备注、归属 `owner_id`、公开前缀 `key_prefix`、Key 哈希 `key_hash`、`scopes`、启用/撤销状态、过期时间、创建/最近使用/撤销时间；只保存 PBKDF2-HMAC-SHA256 哈希，不保存明文；提供创建、按条件查询、列表、撤销（校验归属）与更新最近使用时间操作，并注册到 `create_tables()` 与 `fcw_py_lib.database` 导出。
- 新增 `ApiKeyService`（`fcw_py_lib.service.apikey`）与共享单例 `api_key_service`：生成 `fcw-{应用名}-ak-{随机字符串}` 格式 Key（应用名默认取规范化后的 `CLIENT_ID`，可通过环境变量 `API_KEY_APP_NAME` 或构造函数 `app_name` 指定，避免多个 FCW 应用 Key 混淆），支持名称/备注、`scopes` 权限范围、可选 `expires_in` 过期时长、归属隔离的列表/详情/撤销，以及按哈希定位并校验（格式 → 哈希查库 → 恒定时间比对 → 撤销/禁用 → 过期 → scopes），校验成功返回通用身份信息 `key_id / owner_id / name / scopes / expires_at` 并按节流间隔更新 `last_used_at`。
- 新增 API Key 管理路由（`fcw_py_lib.api.apikey`）：提供 `POST /api/v1/apikey`（完整明文 `key` 仅返回一次）、`GET /api/v1/apikey`、`GET /api/v1/apikey/{key_id}`、`POST /api/v1/apikey/{key_id}/revoke`；默认复用本地 `access_token`（Cookie 或 Bearer）解析当前账户，支持通过 `create_apikey_router(owner_dependency=...)` 替换账户解析依赖。
- 新增 FastAPI 独立鉴权依赖：`create_api_key_dependency(required_scopes=..., header_name=...)` 与默认 `require_api_key`，默认读取 `X-API-Key` 并兼容 `Authorization: Bearer <key>`；支持返回身份信息供路由注入使用。
- 新增 API Key 请求/响应模型：`ApiKeyCreateModel`、`ApiKeyData`、`ApiKeyCreatedData`、`ApiKeyRevokeData` 及 `ApiKeyCreateResponse` / `ApiKeyInfoResponse` / `ApiKeyListResponse` / `ApiKeyRevokeResponse` 响应别名。
- 新增 API Key 错误码：`ApiKey.Missing`、`ApiKey.Invalid`、`ApiKey.Revoked`、`ApiKey.Disabled`、`ApiKey.Expired`（401），`ApiKey.ScopeDenied`（403），`ApiKey.NotFound`（404），`ApiKey.Create.Error`（400）。
- 新增测试 `tests/test_database_apikey.py`、`tests/test_service_apikey.py`、`tests/test_api_apikey.py`，覆盖数据库 DAO、服务层校验/过期/权限/归属隔离、管理路由、默认账户解析与独立鉴权依赖。

### 变更

- 项目版本号同步至 `0.3.0`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。
- `api_key` 表 `key_hash` 改为唯一索引，`key_prefix` 改为应用级公共前缀（不再唯一），校验改为按完整 Key 哈希查库；新增可选环境变量 `API_KEY_APP_NAME`。
- 更新 `README.md`：补充 v0.3.0 版本说明、模块列表与 API Key 管理/鉴权接入文档。

## [0.2.4] - 2026-12-16

### 变更

- 补充 MIT 许可证（`LICENSE`，随 wheel/sdist 分发），打包元数据新增 `License-Expression: MIT` 与 `License-File`，移除 `Private :: Do Not Upload` 分类器，构建依赖提升至 `hatchling>=1.27`（PEP 639）。
- 修正 README 安装说明为按 tag 从 GitHub 安装，或直接安装 GitHub Release 附件中的 wheel。
- 项目版本号同步至 `0.2.4`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。

## [0.2.3] - 2026-12-15

### 新增

- 新增同步 JSON 请求 `Requested.post_json_sync`，用于同步链路上的服务间调用，返回值与 `Requested.post` 保持一致。
- 新增行政区划编码查询模块 `fcw_py_lib.region_lookup`：`resolve_region_prefix` 将省、地级市、区县名称解析为 `location` 编码前缀，覆盖 3200 余条国家统计局区划代码，并剔除开发区等非 GB/T 2260 扩展码。

### 变更

- `Requested._parse_response` 兼容解析 FastAPI 风格错误包 `{"detail": {...}}` 与 `{"detail": "..."}`，避免调用方只能拿到笼统的 `"Request failed"`。
- 通用模型 `AccessModel` / `GetTokenModel` 字段补充 `description`，完善 OpenAPI 字段说明。
- 项目版本号同步至 `0.2.3`（`pyproject.toml` / `src/fcw_py_lib/__init__.py` / `uv.lock` / `README.md`）。

## [0.2.0] - 2026-12-10

### 新增

- 新增认证服务与 SSO 路由：本地 JWT 校验 `JWTService`、标准 OIDC/OAuth2 客户端 `OIDCClientService`、SSO 登录/回调/刷新/登出 `SsoService`。
- 新增 FastAPI SSO 路由 `/api/v1/sid`、`/api/v1/callback`、`/api/v1/logout`、`/api/v1/token/refresh`，并通过 `api/_services.py` 暴露 `jwt_service` / `sso_service` / `oidc_service` 单例。
- 新增 `access` 表 `DBAccess` 与 `oidc_state` 表 `DBOIDCState`，支持令牌校验、撤销与 OIDC 登录状态管理（`state`、`nonce`、PKCE S256）。
- 新增可选依赖 extras：`http`、`db`、`auth`、`all`。

### 变更

- 包名与 import 名由 `fcw-py-pip` 调整为 `fcw-py-lib` / `fcw_py_lib`。
- 项目版本号同步至 `0.2.0`。

## [0.1.0] - 2026-12-10

### 新增

- 初始化 `fcw-py-lib` 核心能力：FastAPI 统一响应包 `ApiResponse`、MessagePack / bytes 编解码、日志与 trace_id 上下文、异常处理、httpx 请求封装 `Requested`、账号/密码/脱敏/Markdown 校验工具、限流与可信代理/数据库 session 中间件、MySQL 读写分离 session 与建表、通用请求/响应模型、OpenAPI 错误响应文档块。
