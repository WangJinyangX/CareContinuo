# 参与开发

## 开始前

阅读[工程约定](AGENTS.md)、[需求文档](docs/需求文档.md)和[架构与模块边界](docs/架构与模块边界.md)，先说明目标、涉及角色和验收编号。完整开发环境需要 Java 21、Python 3.13、uv、Node.js 24、Docker 和 Docker Compose。所有复现资料使用合成数据。

## 宿主源码开发

开发使用当前检出的源码；复现已发布版本的问题时，按 [README 的版本选择方法](README.md#拉取发布镜像)检出准确的 release Tag，避免将其他版本的镜像或附件与源码混用。

使用独立的本机 PostgreSQL 数据库，例如 `carecontinuo_dev`。为 Java 进程设置
`CARE_DB_URL=jdbc:postgresql://localhost:5432/carecontinuo_dev`、`CARE_DB_USER`、`CARE_DB_PASSWORD`
和 `SPRING_PROFILES_ACTIVE=demo`。在根目录执行 `./mvnw spring-boot:run`，Windows 用
`./mvnw.cmd spring-boot:run`。Flyway 初始化该库，API 监听 8080。

在 `web` 执行 `npm ci` 及 `npm run dev`，使用 Vite 输出的本机地址。Vite 将 `/api` 转给 8080。默认人工起草、审核和派发只需数据库、Java API 与 Web，可跳过 Python Agent。

验证真实模型时，在启动 Java API 前设置 `CARE_AGENT_ENABLED=true`。另开终端进入 `agent`，设置 `CARE_OPENAI_KEY_PATH` 指向本机密钥文件，按需设置 `OPENAI_MODEL`，再执行 `uv run --locked uvicorn app.main:app --port 8000`。调用会产生模型用量。

使用 macOS/Linux 的 `export` 或 Windows PowerShell 的 `$env:` 为各进程配置环境。开发库、演示库和预生产库应分别使用。

## 测试

Agent 的固定样本、离线评分、真实模型对照与用量汇总见 [Agent 评测与成本](docs/Agent评测与成本.md)。

- 项目根目录执行 `./mvnw -B verify`，Windows 使用 `./mvnw.cmd -B verify`。
- 在 `agent` 执行 `uv run --locked python -m pytest`。
- 在 `web` 执行 `npm ci`、`npm run check`、`npm run build`。首次运行浏览器测试可执行 `npx playwright install chromium`。
- 浏览器测试使用下列隔离项目。根目录运行 Compose，`web` 目录运行 Playwright。

```powershell
$env:CARE_WEB_PORT = '18081'
docker compose -f compose.yaml -f deploy/compose/verify.yaml -p carecontinuo-accept up --build --wait
$env:CARE_WEB_URL = 'http://127.0.0.1:18081'
$env:CARE_E2E_DB_CONTAINER = 'carecontinuo-accept-postgres-1'
Push-Location web
npm run test:e2e
Pop-Location
```

Playwright 启动时要求两个目标均显式配置，并根据容器标签和端口核验 Web 与 PostgreSQL 属于同一测试项目。CI 执行相同检查。测试使用模型替身和合成数据库。真实 GPT 验收单独记录模型、引用定位和错误状态，仓库中的配置示例只保留路径和变量名。

预生产验收使用独立 TLS、OIDC 测试身份和 PostgreSQL 卷，运行 [AC-10～14 用例与压测](docs/预生产部署与验收.md)。新增 Flyway 迁移需通过空库与 V7 样本升级，工作人员权限修改需验证已有会话失效。

## 构建阶段与发布证据

Verify 的实际构建使用 [阶段取证脚本](deploy/preprod/build_inputs.py)：从同一份 Compose 构建图导出四个正式运行镜像、四个具名应用中间阶段，以及独立 Syft 维护工具的构建与运行镜像，记录原始不可变基础镜像、构建配置摘要、有序层、复制产物以及实际解析的构建依赖。中间阶段和扫描工具不会成为正式应用镜像。官方 Node 24 构建仅使用经过发行摘要验证的实际运行时及许可；CI 的限定 npm 锁和 wheel 物化方式保留完整依赖、实际平台、文件身份及工具证据，开发者使用的 npm 和 uv 入口不变。更改依赖锁后必须重新证明实际平台兼容性；不能仅以锁声明零告警替代实际构建。

合成测试和预生产分别核对其实际运行的镜像身份。全严重级别的已知公告报告、基础/中间/最终镜像的 SBOM、当前源码锁及实际依赖报告分别保留；预生产身份服务、使用的扫描和 SBOM 工具也有实际镜像取证。CI 的 `verify-stage-input-evidence`、`preproduction-stage-input-evidence` 仅提供最小脱敏摘要、逐件原始摘要及由本版公开证书密封的原件。私钥只由本机证据保管者持有，不能提交或上传。正式候选须从实际 CI 取回密文，核对完整摘要、逐文件解封；不要把七天临时 Actions 归档当长期验收资料。发布下一版时更新对应公开证书并验证配对，不复用其他版本的私钥。单元复核命令为 `python3 -B -m unittest discover -s deploy/preprod -p test_build_inputs.py`。缺失报告或未解决的已知告警阻断验收，不能用最终成品报告替代构建阶段。正式交付的许可材料、匿名下载及独立恢复另见[发布验收](docs/发布验收.md)。

## 提交约定

1. 以可独立验证的业务改动组织提交，提交前检查差异并运行相关测试。
2. PR 写清业务规则、影响范围、测试命令、结果和剩余风险。涉及迁移时写明升级顺序。已应用迁移保留原文。
3. 分阶段开发时，等上一阶段的提交通过 CI 再继续。失败在所属阶段定位并修复。Verify 在 PR 和 main 推送时运行常规验证与预生产回归；正式制品候选仍由指定的发布工作流单独生成。
4. 安全问题按[安全政策](SECURITY.md)报告。
