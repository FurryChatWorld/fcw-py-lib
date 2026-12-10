# AGENTS.md

本文件用于约束本仓库中的人类开发者与 AI 编码代理。所有改动（包括 AI 生成的代码）都必须遵守以下规范。

## 1. 仓库与分支模型

- 上游仓库（唯一合并目标）：`FurryChatWorld/fcw-py-lib`，远程名 `upstream`。
- 个人 fork（日常开发）：`Furry-yide/fcw-py-lib`，远程名 `origin`。
- `main` 只作为稳定分支，**禁止直接向 `upstream/main` push**。
- 所有代码通过 Pull Request 合并到 `upstream/main`。

标准流程：

```bash
git fetch origin
git fetch upstream
git switch main
git rebase upstream/main          # 或 merge upstream/main
git switch -c feat/your-change
# ... 开发 ...
git push -u origin feat/your-change
# 然后在 GitHub 向 FurryChatWorld/fcw-py-lib:main 开 PR
```

要求：

- PR 合并前必须通过 CI、代码审查，并解决所有 review 讨论。
- 不要 force-push 已被他人使用的分支。
- 一个 PR 只做一件事，避免混入无关格式化或重构。
- 合并方式以仓库维护者设置为准，不要自行改写历史。

## 2. 项目身份与兼容性

- 包名（PyPI/distribution）：`fcw-py-lib`
- import 名：`fcw_py_lib`
- 最低 Python 版本：`>=3.10`
- 构建后端：`hatchling`，包目录 `src/fcw_py_lib`

必须保持的兼容性约束：

- 包内部一律使用相对导入；**禁止**出现 `from lib.*` / `import lib`。
- **不得重命名已有环境变量**（如 `DBPOOL`、`SQL_*`、`RATE_LIMIT_*`、`TRUSTED_PROXIES`、`LOG_ADDRESS`、`EMAIL_DOMAIN`、`SSO_*`、`OIDC_*`、`COOKIE_*` 等）。
- 不在 import 阶段强制校验必填环境变量；应用应在启动时调用 `check_env_vars()`。
- `ApiResponse.error` 的默认 HTTP 状态码保持为 `400`。
- 已公开的模块、类、函数、响应结构保持向后兼容；破坏性变更必须提升 major/minor 版本并在 README 说明。
- `create_tables()` 必须注册所有 ORM 表；新增表时同步更新 `database/__init__.py`。

## 3. 目录结构

```text
src/fcw_py_lib/
├── api/                  # 可选 FastAPI 路由
│   ├── _services.py      # jwt_service / sso_service / oidc_service 单例
│   └── sso.py            # SSO 路由
├── database/
│   ├── base.py           # ORM Base
│   ├── config.py         # 读写分离、session、建表
│   ├── access.py         # access 表
│   └── oidc.py           # oidc_state 表
├── service/
│   ├── jwt.py            # 本地令牌校验
│   ├── oidc.py           # OIDC/OAuth2 客户端
│   └── sso.py            # SSO 会话编排
├── api_response.py       # 统一响应包
├── settings.py           # 环境变量
├── models.py             # 通用 / SSO 模型
├── middleware.py         # 限流、可信代理、DB session
└── ...
tests/                    # pytest 测试
```

放置约定：

- 纯业务逻辑放 `service/`，不要直接塞进路由。
- FastAPI 路由放 `api/`，路由只做参数校验、调用 service、返回响应。
- ORM 模型放 `database/`，一张表一个模块。
- 通用数据结构放 `models.py`；不要在每个模块重复定义。

## 4. 代码风格

- 4 空格缩进，行宽不超过 120（见 `[tool.ruff]`）。
- 新增公共函数/方法应带类型注解；新增行为应有中文 docstring 或清晰注释。
- 使用 `loguru.logger` 记录日志，禁止 `print`。
- 错误统一通过 `ApiResponse.error(code=..., message=...)` 抛出；错误码命名保持现有风格（如 `Token.Expired`、`SSO.GetToken.Error`）。
- 不要在日志中输出完整 token、client_secret、Cookie 值等敏感信息；需要标识时使用 `Desensitization`。
- 依赖按需引入；可选依赖相关代码不要影响仅安装基础包的用户。

## 5. 测试规范

- 测试框架：`pytest`（已配置 `asyncio_mode = "auto"`）。
- 任何行为变更、缺陷修复、新接口都必须补充或更新测试。
- 常用命令：

```bash
uv sync --all-extras
uv run pytest
# 无网络环境
uv run --offline pytest
```

- 数据库测试使用内存 SQLite（`sqlite://`）和 `Base.metadata.create_all()`。
- 路由测试使用 FastAPI `TestClient`，并通过 `monkeypatch` 替换 `sso_service` 等外部依赖，禁止真实请求 SSO。
- OIDC/HTTP 测试必须 mock `Requested`，禁止访问真实网络。
- 测试不要依赖执行顺序、真实时间或本地环境变量；使用 `monkeypatch` 控制。
- 提交前至少保证全部测试通过。

## 6. 构建与产物验证

```bash
uv lock
uv build
```

- 不要提交 `dist/`、`.venv/`、`__pycache__/`、`.pytest_cache/` 等产物。
- 版本号同时修改：
  - `pyproject.toml` 的 `[project].version`
  - `src/fcw_py_lib/__init__.py` 的 `__version__`
- 构建后应检查：
  - wheel 中包含新增模块；
  - 从 wheel 解压目录或干净环境导入核心模块成功；
  - `uv.lock` 已同步更新。

## 7. 依赖与 extras

- 使用 `uv` 管理依赖，提交 `uv.lock`。
- `http`：`httpx` 相关能力。
- `db`：SQLAlchemy、advanced-alchemy、pymysql。
- `auth`：认证服务，必须同时包含 `http` 与 `db` 依赖。
- `all`：所有可选依赖的并集。
- 新增可选依赖时同步更新 `auth` / `all`，并在 README 说明。

## 8. 环境变量与安全

- 所有配置从 `fcw_py_lib.settings` 读取，不要在业务代码里直接 `os.getenv`（除非确有必要并说明）。
- 禁止提交 `.env`、密钥、证书、真实 token、生产地址等敏感信息。
- Cookie 相关改动必须考虑：
  - `HttpOnly`（refresh token 必须 HttpOnly）
  - `Secure`（由 `COOKIE_SECURE` / 环境控制）
  - `SameSite`
  - `domain`（由 `ROOT_DOMAIN` 控制）
- OIDC 流程必须保留 `state` 校验、`nonce` 校验和 PKCE（S256）。
- 新增外部请求时设置合理超时，并处理超时/网络错误。

## 9. 提交与 PR 规范

提交信息使用 `type: 描述` 形式，type 可取：

- `feat`：新功能
- `fix`：缺陷修复
- `refactor`：重构（不改变行为）
- `docs`：文档
- `test`：测试
- `chore`：构建/依赖/杂项
- `perf`：性能优化

PR 描述至少包含：

1. 变更目的与范围；
2. 主要改动点；
3. 测试方式与结果（如 `85 passed`）；
4. 兼容性影响 / 环境变量变化（如有）；
5. 关联 issue（如有）。

## 10. AI 编码代理检查清单

在动手前：

- [ ] 阅读本文件与 README。
- [ ] 确认当前分支基于最新 `origin/main`，并从其创建 `feat/*` 或 `fix/*` 分支。

提交前：

- [ ] 没有引入 `from lib.*`。
- [ ] 没有重命名已有环境变量。
- [ ] 新增/修改行为已有测试。
- [ ] `uv run pytest` 全部通过。
- [ ] `uv build` 成功，版本号已同步。
- [ ] 未提交 `dist/`、`.venv/`、缓存或密钥。
- [ ] diff 聚焦，无无关改动。

未经明确指示，AI 代理不得：

- 直接 push 到 `upstream/main`；
- 创建或覆盖 release / tag；
- 修改仓库可见性、分支保护或 CI 密钥；
- 执行 `git push --force`、`git reset --hard` 等破坏性操作。

完成后应汇报：改动文件、测试结果、构建结果、以及需要人工确认的事项。
