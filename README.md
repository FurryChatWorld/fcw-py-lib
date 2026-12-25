# fcw-py-lib

FCW 项目共用的 Python 基础包，提供 FastAPI 统一响应、MessagePack 编解码、日志、限流、数据库连接、校验工具等能力。对 FCW 旗下项目及其他使用者开源，采用 MIT 许可证。

- 仓库：<https://github.com/FurryChatWorld/fcw-py-lib>
- 包名：`fcw-py-lib`
- import 名：`fcw_py_lib`
- 版本：`0.3.0`
- 许可证：MIT（见 [LICENSE](LICENSE)）

## 版本说明

完整变更记录见 [CHANGELOG.md](CHANGELOG.md)。

- **v0.1.0**：核心能力（统一响应、MessagePack、日志、异常处理、HTTP 封装、校验工具、限流、数据库连接、通用模型）。
- **v0.2.0**：新增认证服务与路由：本地 JWT 校验、标准 OIDC 客户端、SSO 登录/回调/刷新/登出，以及对应的 `access`、`oidc_state` 数据表。
- **v0.2.3**：通用模型字段补充 `description`；新增同步 JSON 请求 `Requested.post_json_sync`；新增行政区划编码查询 `region_lookup`。
- **v0.2.4**：元数据发布，无运行时变更——新增 MIT 许可证（`LICENSE`，随 wheel/sdist 分发），打包元数据补充 `License-Expression: MIT` 与 `License-File`，移除 `Private :: Do Not Upload` 分类器，构建依赖提升至 `hatchling>=1.27`（PEP 639），安装文档改为按 tag 从 Git 安装。
- **v0.3.0**：新增通用 API Key 组件（`api_key` 表、`ApiKeyService`、`/api/v1/apikey` 管理路由与 `require_api_key` 鉴权依赖），支持 Key 哈希存储、`scopes` 权限范围、过期时间、归属隔离与撤销。


## 安装

**本包未发布到 PyPI**，请从 GitHub 仓库按 tag 安装（`fcw-py-lib` 只是包名 / `import` 名，`pip install fcw-py-lib` 会失败）。

```bash
# 基础能力
pip install "fcw-py-lib @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.2.4"

# 按需安装可选依赖
pip install "fcw-py-lib[http] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.2.4"
pip install "fcw-py-lib[auth] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.2.4"  # 认证服务，自动包含 http + db
pip install "fcw-py-lib[db] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.2.4"
pip install "fcw-py-lib[all] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.2.4"
```

用 uv 的项目推荐写进 `pyproject.toml`，让 `uv.lock` 锁定 commit：

```toml
[project]
dependencies = ["fcw-py-lib[all]"]

[tool.uv.sources]
fcw-py-lib = { git = "https://github.com/FurryChatWorld/fcw-py-lib.git", rev = "v0.2.4" }
```

```bash
uv sync
```

也可以用 `uv add` 直接添加（会自动写入上面的 `[tool.uv.sources]`）：

```bash
uv add "fcw-py-lib[all] @ git+https://github.com/FurryChatWorld/fcw-py-lib.git@v0.2.4"
```

约定：

- **始终按 tag 固定版本**（如 `@v0.2.4`），不要指向分支名；升级时改 tag 并重新生成 `uv.lock` / `requirements.txt`。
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
| `fcw_py_lib.exception_handlers` | `exception_handlers.py` | 422 / HTTPException 统一处理 |
| `fcw_py_lib.http` | `requests.py` | httpx 异步/同步请求封装 |
| `fcw_py_lib.jwt_auth` | `jwtAuth.py` | JWT 校验 |
| `fcw_py_lib.validators` | `validators.py` | 账号、密码、脱敏、Markdown、hex 工具 |
| `fcw_py_lib.region_lookup` | `region_lookup.py` | 行政区划名称 → GB/T 2260 编码 |
| `fcw_py_lib.middleware` | `middleware.py` | 限流、可信代理 IP、数据库 session 中间件 |
| `fcw_py_lib.models` | `models.py`（通用部分） | 通用请求/响应/SSO/API Key 模型 |
| `fcw_py_lib.api_doc_responses` | `api/_doc_responses.py` | OpenAPI 错误响应文档块 |
| `fcw_py_lib.settings` | `loadenv.py` | 环境变量读取（保持原变量名） |
| `fcw_py_lib.service.jwt` | `service/jwt.py` | 本地 access 表令牌校验 `JWTService` |
| `fcw_py_lib.service.oidc` | `service/oidc.py` | 标准 OIDC/OAuth2 客户端 `OIDCClientService` |
| `fcw_py_lib.service.sso` | `service/sso.py` | SSO 登录、回调、刷新、登出 `SsoService` |
| `fcw_py_lib.service.apikey` | `service/apikey.py` | API Key 生成（`fcw-{应用名}-ak-{随机字符串}`）、查询、撤销与校验 `ApiKeyService` |
| `fcw_py_lib.api.sso` | `api/sso.py` | SSO FastAPI 路由 `/api/v1/sid` 等 |
| `fcw_py_lib.api.apikey` | `api/apikey.py` | API Key 管理路由 `/api/v1/apikey` 与鉴权依赖 |
| `fcw_py_lib.database.base` | `database/_base.py` | ORM Base |
| `fcw_py_lib.database.config` | `database/_config.py` | MySQL 读写分离、session、建表 |
| `fcw_py_lib.database.access` | `database/accessSQL.py` | `access` 表 `DBAccess` |
| `fcw_py_lib.database.apikey` | `database/apikey.py` | `api_key` 表 `DBApiKey` |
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
    validation_exception_handler,
)
```

启动时初始化日志、注册异常处理：

```python
setup_logger()

app.add_exception_handler(RequestValidationError, validation_exception_handler)
app.add_exception_handler(HTTPException, http_exception_handler)
app.add_middleware(DatabaseSessionMiddleware)
app.add_middleware(RateLimitMiddleware)
```

需要数据库时：

```python
app.add_event_handler("startup", create_tables)
```

`create_tables()` 会自动注册并创建 `access`、`oidc_state`、`api_key` 三张表。

### 接入 SSO 路由（v0.2）

```python
from fcw_py_lib.api.sso import router as sso_router
from fcw_py_lib.api._services import jwt_service, sso_service

app.include_router(sso_router)
```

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
from fcw_py_lib.service import ApiKeyService, JWTService, OIDCClientService, SsoService
from fcw_py_lib.database import DBAccess, DBApiKey, DBOIDCState
```

### API Key（v0.3.0）

#### 接入管理接口

```python
from fcw_py_lib.api.apikey import router as apikey_router

app.include_router(apikey_router)
```

提供以下接口（前缀 `/api/v1`，默认复用本地 `access_token` Cookie / Bearer 鉴权）：

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/apikey` | 创建 API Key，完整明文 `key` 仅在本次响应返回一次 |
| `GET` | `/apikey` | 列出当前账户的 API Key 元信息 |
| `GET` | `/apikey/{key_id}` | 查看单个 API Key 元信息 |
| `POST` | `/apikey/{key_id}/revoke` | 撤销 API Key |

如果业务项目使用自己的登录态，可以在创建路由时注入账户解析依赖：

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
- 日志：`LOG_ADDRESS`
- 邮件：`EMAIL_DOMAIN`
- CORS：`ALLOW_ORIGINS`
- Cookie：`COOKIE_PREFIX`、`ROOT_DOMAIN`、`COOKIE_SECURE`
- SSO/OIDC：`SSO_URL`、`REDIRECT_URL`、`CALLBACK_URL`、`OIDC_ISSUER`、`OIDC_SCOPE`、`OIDC_INTROSPECT_CACHE_TTL`
- API Key：`API_KEY_APP_NAME`（可选，未设置时使用 `CLIENT_ID`）
- 管理：`ADMIN_PERMISSION_LIST`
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
