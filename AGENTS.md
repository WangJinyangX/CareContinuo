# CareContinuo 工程约定

CareContinuo 面向单院多科室的合成演示和预生产，负责预约、接诊、复诊与随访协作。不提供真实医疗决策、诊断或治疗建议；Agent 仅提取经人工逐条核对的证据和候选。

## 模块与入口

- Java 21 / Spring Boot：`src/main/java/app/carecontinuo`。`identity` 管理身份与科室权限，`scheduling` 管理预约和排班，`care` 管理诊疗记录及资料更正，`followup` 管理任务版本、审核、派发、转派及复诊，`notification` 管理持久消息与待办；查询投影、投递及共享的待办授权条件分开维护，`agent` 管理提取任务及生命周期。
- Python：`agent/app` 管理外部模型调用、结构化契约及证据校验；`agent/evals` 进行独立模型评测。
- Vue：`web/src` 保留路由、角色入口和共享工具；`web/src/followup`、`web/src/scheduling`、`web/src/revisit` 分别管理随访、排班接诊及跨工作台共用的复诊组件。Agent 数据契约独立于 Vue 组件。浏览器业务测试在 `web/tests`。
- 部署：根目录 `compose.yaml` 为默认入口；场景文件位于 `deploy/compose/`，共享 API/PostgreSQL 构建位于 `deploy/docker/`，服务专属 Dockerfile 随 Agent/Web。预生产独立编排从仓库根目录调用时使用 `--project-directory .`，相关工具位于 `deploy/preprod`。
- 需求、模块细节、历史验收、外部接入和部署的入口见 [README.md](README.md)、[CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md) 和 `docs/`。

## 工作和验收

- Windows 使用 `./mvnw.cmd -B verify`，Linux/macOS 使用 `./mvnw -B verify`；Python 在 `agent` 执行 `uv run --locked python -m pytest`；Web 在 `web` 执行 `npm ci`、`npm run check`、`npm run build`。
- 浏览器和预生产测试按贡献指南使用合成账号和隔离数据库；真实模型测试须明确授权，不操作真实病历、交易或外发渠道。离线模型夹具不能替代真实模型验收。
- API 镜像仅接收 Maven wrapper、pom.xml 和 src/main，正式 JAR 跳过测试编译。CI 仍在完整检出上运行 Maven verify，并对实际镜像内的版本、迁移和测试类隔离做交叉验证。
- 保持现有授权、锁顺序和事件幂等约定；资料更正、派发、交接及消息生成涉及共享诊疗记录锁。采用新增 Flyway 迁移并分别检验空库和既有数据；不可修改已应用的迁移。
- 修改 Agent 提示词、提取契约、证据校验或模型时，先执行离线测试，再用合成资料对照模型评测。候选须经人工审核才生效。
- 不提交凭据、本机配置、原始运行数据、私有维护记录或临时产物。开发分支通过 PR 合入 main，核查最新提交的验证、质量与安全检查，再按发布流程完成验收。
