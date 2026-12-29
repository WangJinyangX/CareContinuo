# CareContinuo 诊程桥

诊程桥让一家医院的多个科室协作跟进出院患者。随访员根据出院资料拟定安排，医生核对出处后派发，患者预约复诊并反馈。接诊完成后，随访员可用同一条接诊记录核实结果。

仅供合成数据演示与预生产验证，不用于真实医疗决策、诊断或治疗建议。

- **Agent 候选可追溯**，医护审核时能逐条对照候选、草稿和原文。资料更正后重新审核，未核实的冲突阻断派发。
- **多科室协作时**，负责人可以科内转派或发起跨科交接。接手人按任务权限查看引用依据，原科室继续维护资料和审核。

[正式版本（Latest）](https://github.com/WangJinyangX/CareContinuo/releases/latest) · [快速开始](#快速开始) · [完整随访体验](#完整随访体验) · [患者端实拍](#前端实拍) · [架构与代码入口](#架构与代码入口) · [开发与验收](#开发与验收)

## 医护审核实拍

随访员把「全科门诊复诊」改成了「全科门诊复诊与报告核对」。医生可以看到改动，点击「定位原文」核对日期和引文，再选择审核通过或退回修改。**患者只会收到审核后派发的安排。**

![医生对照 Agent 原始候选与人工改写后的复诊草稿](docs/images/agent-review/comparison.png)

<details>
<summary>查看候选处理、引文高亮与手机端审核</summary>

随访员核对两份资料提取的复诊和待查结果。填入草稿后可继续修改，保存才计为采纳。

![候选、逐字引文和草稿编辑区](docs/images/agent-review/draft.png)

![在原文中高亮 Agent 引用的部分](docs/images/agent-review/quotation.png)

<img src="docs/images/agent-review/mobile.png" width="340" alt="手机端按顺序展示原始候选和本版草稿">

</details>

以上实拍来自 v0.2.0 隔离环境，使用合成资料和真实 `gpt-6.2-sol`。默认部署可手工起草、审核和派发，无需模型密钥。 [体验随访](#完整随访体验) · [启用真实模型](#可选真实模型)

当前源码在同一行出现相同引文时显示命中数，可逐处切换并对照前后文。先核对资料标题、版本号和唯一版本编号；两个不同文件可以同名且同为第 1 版。无法判断哪一处表达当前安排时，请退回人工核实。切换引文不会采纳候选，也不会审核或派发随访。

[随访审核的浏览器回归](web/tests/agent.spec.ts)使用模型夹具，覆盖采纳、引文定位与冲突处理。真实模型效果另见 [33 条合成样本与评分口径](docs/Agent评测与成本.md)。

## 可以做什么

| 使用者 | 实际能力 |
| --- | --- |
| 患者 | 预约、退改约和签到，查看已派发的随访、检查进展及站内消息。符合要求的复诊时段无号时可申请协助或候补，收到提醒后自行确认预约。 |
| 随访人员 | 登记合成出院资料，手工录入或导入 UTF-8 文本。本机演示还支持带文本层的 PDF，合成预生产默认只接受文本附件。起草复诊和待出检查结果任务，处理反馈、核实和交接。 |
| 接诊医生与审核医生 | 接诊医生完成模拟接诊。指定审核医生核对原文、版本差异和受影响的预约，审核并派发随访。 |
| 运营人员 | 放号、预览停诊影响、分派回电、记录联络结果及跟进通知补发。本机演示还可维护科室和医生。 |
| 管理员（合成预生产） | 维护科室、人员岗位和会话，为负责人或审核人不可用的随访安排接替。 |

本机默认人工起草，合成预生产使用模型替身。按下文配置真实模型后，Agent 从本次授权的资料片段提取原文明确写出的复诊安排或待跟进检查，并返回逐字引用。Java 核对资料版本和出处，审核医生通过并派发后，患者才能看到安排。目前使用站内通知和合成医疗数据。 [外部系统接入边界](docs/P2外部系统接入.md)

## 快速开始

准备 Git、Docker 和支持 `!reset`、`up --wait` 的 Docker Compose。以下两种方式任选一种，默认只监听 `127.0.0.1:18080`。已有数据库请先看[升级与回退](docs/部署与维护.md#升级现有实例)。

### 拉取发布镜像

按[安装指南](docs/部署与维护.md#拉取发布镜像)获取同一正式 Tag 的源码和发布附件，核对 `SHA256SUMS`、`images.json` 与 `compose.release.yaml` 后，在该版本目录运行下列命令。四个 Linux amd64 镜像均按摘要拉取。

```sh
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml pull
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml up --no-build --pull never --wait
```

### 从源码构建

```sh
printf '输入 Releases 中已发布的正式 Tag: '
read -r VERSION
git clone --branch "$VERSION" --depth 1 https://github.com/WangJinyangX/CareContinuo.git
cd CareContinuo
docker compose -p carecontinuo-source up --build --wait
```

两条路线使用不同的数据库卷。首次启动自动建库并创建演示账号。[端口与本机配置](docs/部署与维护.md#配置) · [常见问题](docs/部署与维护.md#常见问题) · [停止与数据](docs/部署与维护.md#停止与数据)

### 访问

打开 [http://127.0.0.1:18080](http://127.0.0.1:18080)。[状态接口](http://127.0.0.1:18080/api/v1/status)返回 `{"service":"carecontinuo","status":"ready"}` 后即可登录。新演示库的下列账号共用演示密码 `demo-care-2026`，仅用于本机合成环境。

| 账号 | 界面身份 | 本次任务 |
| --- | --- | --- |
| `operations` | 排班运营 | 为陈医生开放号源 |
| `followup` | 林随访员 | 登记出院资料、起草、送审、核实 |
| `doctor` | 陈医生 | 审核、派发和模拟接诊 |
| `patient-a` | 患者甲 | 收消息、预约复诊、签到、反馈 |

### 首次使用

1. 用 `operations` 登录「排班与放号」，选择陈医生，将开始时间设为一小时后、结束时间设为两小时后，号源数量填 1，点击「开放号源」。
2. 用 `patient-a` 登录，在「预约挂号」找到该时段，点击「预约此时段」。打开「我的预约」，确认状态为「已预约」。
3. 在这条记录点击「取消预约」并确认。记录变为「已取消」，该时段恢复一个号源。完整的出院、审核和复诊流程见下节。

## 完整随访体验

以下以患者甲的**合成出院复诊**为例。完成出院资料登记后即可起草，无需先走一次普通门诊。手工路线无需模型密钥。在不同浏览器会话分别登录角色，或每步切换账号。

1. **运营放号。** 在「排班与放号」选择陈医生（全科门诊），将开始时间设在约 45–60 分钟后，结束时间比开始晚 1 小时，号源数量填 2，点「开放号源」。记下该时段的北京时间日期。系统在开诊前 30 分钟关闭预约入口。
2. **随访员登记出院资料。** 在「随访工作台」展开「登记合成出院记录」，选择全科门诊，填写合成患者编号 `DEMO-A` 和姓名「患者甲」，再填入出院日期及唯一记录编号，例如 `DEMO-REVISIT-001`，然后登记。选中这条诊疗记录，展开「导入和更正资料」，以「合成出院小结」为标题录入「本记录仅用于合成演示。请在【复诊日期】到全科门诊复诊。」，将占位符 `【复诊日期】` 替换为上一步记录的北京时间日期，点「保存资料版本」。
3. **提交草稿并审核派发。** 在「新建随访草稿」选择陈医生与「复诊」，填事项标题「合成出院复诊体验」、全科门诊，以及与开放时段同日的复诊起止日期。选择晚于就诊时间的独立完成期限，填写安排内容，勾选刚录入的资料出处，保存并「提交审核」。陈医生从「工作待办」打开该任务，点击「定位原文」核对内容和日期，依次点「审核通过」和「派发随访」。
4. **患者查看通知并预约。** 等后台任务生成站内消息，患者甲从「站内消息」点「查看随访安排」。在随访详情选择符合日期和科室要求的时段，点「预约复诊」。在「复诊预约记录」确认显示「已预约」，也可在「我的预约」查到同一笔。
5. **签到并完成模拟接诊。** 患者甲从「我的预约」签到。签到从开诊前 15 分钟开始，开诊满 15 分钟即关闭。陈医生在「接诊列表」选择该预约，点「开始接诊」「录入接诊结果」，填写合成记录并「确认完成」。原随访可看到关联接诊完成。
6. **患者反馈，随访员核实。** 患者甲从随访详情点「填写反馈或联系医护」，选「已完成」并提交合成反馈。随访员打开原任务，点「核实结果」，在「核实依据」选择刚完成的接诊，填写处理依据并确认。患者重新打开随访，能看到「医护已核实」和关联复诊接诊记录。

### 可选真实模型

准备可访问 OpenAI API 的账号和本机密钥文件。以下命令以只读方式挂载该文件，调用会产生模型用量，请使用合成资料。`OPENAI_MODEL` 默认是 `gpt-6.2-sol`，可按账号可用的模型调整。

**发布镜像路线**在拉取镜像的 Tag 目录中执行。保留 `compose.release.yaml` 的固定镜像摘要，追加 `deploy/compose/live.yaml` 后，API 接受提取请求，Agent 获得访问模型所需的网络和只读密钥。 [拉取发布镜像](#拉取发布镜像)

```powershell
$env:CARE_OPENAI_KEY_FILE = (Resolve-Path "$env:LOCALAPPDATA/CareContinuo/openai-api-key").Path
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml -f deploy/compose/live.yaml up --no-build --wait
```

Linux 或 macOS 终端可用 `export CARE_OPENAI_KEY_FILE=/本机绝对路径/openai-api-key` 设置已有密钥文件。**源码路线**在源码根目录设置同一变量，再运行 `docker compose -p carecontinuo-source -f compose.yaml -f deploy/compose/live.yaml up --build --wait`。

1. 按[完整随访体验](#完整随访体验)放号并登记资料。确认小结写明具体日期和复诊科室。可另加一份合成记录「检查报告尚未出具，出院后请跟进检查结果」。
2. 随访员点击「从当前资料提取」，逐条查看候选日期与引文。点「定位原文」核对上下文，用「填入草稿」带入选中的候选。补齐审核医生、复诊科室和独立的完成期限。保存后可在详情查看采纳对照，再提交审核。
3. 指定医生从工作待办进入随访，对照变更项和资料原文。需修改时退回并说明原因，确认后再审核、派发。若日期冲突，先核实双方原文。资料确有错误时应更正后重拟，模型误报需由审核医生记录依据后解除。

「原样采用」只表示保留了模型提供的字段与引用。复诊科室、完成期限等仍需医护确认。人工重拟的版本不会继承旧版候选，患者和跨科室接手人看不到原始候选。详情见[采纳与审核](docs/架构与模块边界.md#agent-采纳与审核)。

## 前端实拍

以下实拍采集于 **2026-11-22**，界面对应前端改版 `b0f2d91`，已随 **v0.1.1** 发布。截图使用隔离数据库和合成账号采集。 [前端改版提交](https://github.com/WangJinyangX/CareContinuo/commit/b0f2d918fb6467d709970aa836744a092bc7824b) · [v0.1.1 发布页](https://github.com/WangJinyangX/CareContinuo/releases/tag/v0.1.1) · [早期原文定位](docs/images/workspace-redesign/staff-source-review.webp) · [v0.1.0 随访实拍](docs/images/revisit-demo.png) · [合成预生产人员管理](docs/images/staff-admin-demo.png)

这是另一组患者端演示。患者在「合成出院复诊体验」里看到三条记录。预约已完成、患者已反馈、医护已核实各有独立状态。随访员核对关联的接诊记录后，患者才能看到「医护已核实」。[按角色重走这条流程](#完整随访体验)

<img src="docs/images/workspace-redesign/patient-verified.webp" width="326" alt="患者端显示医护核实依据、关联复诊接诊完成和反馈处理结果">

<details>
<summary>查看登录页与预约后的患者首页</summary>

![诊程桥登录页，左侧显示门诊、出院随访和复诊导视，右侧为登录表单](docs/images/workspace-redesign/login.webp)

患者首页显示刚预约的复诊及待完成随访。

![患者工作台显示实际预约、待完成随访和快捷导航](docs/images/workspace-redesign/patient-workspace.webp)

</details>

## 架构与代码入口

```mermaid
flowchart LR
  Browser["患者和工作人员"] --> Web["Vue / Nginx"]
  Web --> API["Spring Boot API"]
  Web --> Keycloak["预生产 Keycloak"]
  API --> DB[("PostgreSQL")]
  Worker["后台任务"] --> DB
  Worker --> Agent["FastAPI Agent"]
  Agent --> Model["可选模型接口"]
```

Spring Boot 负责对象授权、号源库存、资料版本和人工审核。通知先由 PostgreSQL Outbox 保存，后台任务校验当前业务状态后生成站内消息。本机演示在 API 进程内运行后台任务。合成预生产独立运行 Worker，API 实例通过 PostgreSQL 共享会话。

| 路径 | 职责 |
| --- | --- |
| [Java 业务模块](src/main/java) · [数据库迁移](src/main/resources/db/migration) | 预约、诊疗资料、随访、通知、授权与 Flyway 迁移；[随访规则](src/main/java/app/carecontinuo/followup/FollowupPolicy.java)与事务编排分离 |
| [Web](web/src) · [随访](web/src/followup) · [排班接诊](web/src/scheduling) · [复诊协作](web/src/revisit) · [浏览器验收](web/tests) | 按角色与业务维护页面，跨工作台共用复诊组件及独立的 Agent 数据契约 |
| [Agent](agent/app) | [结构契约](agent/app/contracts.py)、[模型调用](agent/app/extraction.py)、[原文与日期核对](agent/app/evidence.py)；评测样本与复现入口见 [Agent 评测](agent/evals) |
| [默认编排](compose.yaml) · [场景编排](deploy/compose) | 默认演示、隔离验证、真实模型覆盖与独立预生产配置 |
| [共享构建](deploy/docker) · [Agent 构建](agent/Dockerfile) · [Web 构建](web/Dockerfile) | API 与 PostgreSQL 共享配方归置于部署目录，服务专属配方随源码 |
| [预生产部署](deploy/preprod) | 隔离部署、迁移验证、扫描和恢复 |

## 开发与验收

- **宿主开发**使用 Java 21、Python 3.13 与 uv、Node.js 24 和独立 PostgreSQL。开发环境、浏览器测试和隔离要求见[贡献指南](CONTRIBUTING.md)。
- **医护工作台**支持接诊状态筛选、分页、随访审核与跨科室交接。 [模块边界与状态流转](docs/架构与模块边界.md#多科室工作台的模块边界)
- **Agent 回归**覆盖原样和修改后采纳、并发重复保存、出处定位及角色可见性。模型输出质量与业务流程分开评测。 [评测与成本](docs/Agent评测与成本.md) · [浏览器用例](web/tests/agent.spec.ts)
- **本地验证**在仓库根目录运行 `./mvnw -B verify`，在 `agent` 运行 `uv run --locked python -m pytest`，在 `web` 运行 `npm ci`、`npm run check` 和 `npm run build`。Windows 的 Maven 入口为 `./mvnw.cmd`。
- **运行与交付**见[本机升级与恢复](docs/部署与维护.md#升级现有实例)、[合成预生产与容量验证](docs/预生产部署与验收.md)、[发布验收](docs/发布验收.md)。发现安全问题请按[安全政策](SECURITY.md)私密报告。

[需求文档](docs/需求文档.md) · [贡献指南](CONTRIBUTING.md) · [GitHub Issues](https://github.com/WangJinyangX/CareContinuo/issues) · [安全政策](SECURITY.md) · [项目 MIT 许可证](LICENSE) · [Maven Wrapper 许可](.mvn/wrapper/LICENSE) · [Maven Wrapper 声明](.mvn/wrapper/NOTICE)
