# CareContinuo 诊程桥

CareContinuo 面向单院多科室的合成演示与预生产，串联门诊预约、模拟接诊和出院随访。它提供医护协作与可追溯的 Agent 候选，不用于真实医疗决策、诊断或治疗建议。

- **从随访到复诊**，患者按医护派发的安排预约、签到和反馈。随访人员可从原任务查看接诊记录并核实结果。
- **Agent 候选可追溯**，医护审核时能逐条对照候选、草稿和原文。资料更正后重新审核，未核实的冲突阻断派发。
- **多科室协作时**，负责人可以科内转派或发起跨科交接。接手人按任务权限查看引用依据，原科室继续维护资料和审核。

**当前推荐正式版：[v0.2.1](https://github.com/WangJinyangX/CareContinuo/releases/tag/v0.2.1)。** 可在 [GitHub Releases](https://github.com/WangJinyangX/CareContinuo/releases) 选择其他正式版，源码标签和安装附件须来自同一版本。应用镜像平台为 Linux amd64，本机体验和预生产验证均使用合成数据。该正式版已通过 38 项浏览器业务回归、3 次真实模型代表性合成流程、四镜像匿名获取、空库首装和旧库恢复；[查看版本、证据与限制](docs/历次发布验收.md#v021-工程迁移与发布验收)。

**GitHub Packages：** [API](https://github.com/WangJinyangX/CareContinuo/pkgs/container/carecontinuo-api) · [Web](https://github.com/WangJinyangX/CareContinuo/pkgs/container/carecontinuo-web) · [Agent](https://github.com/WangJinyangX/CareContinuo/pkgs/container/carecontinuo-agent) · [PostgreSQL](https://github.com/WangJinyangX/CareContinuo/pkgs/container/carecontinuo-postgres)。具体版本的四镜像摘要及校验附件以[该版 Release](https://github.com/WangJinyangX/CareContinuo/releases/tag/v0.2.1) 为准。

[快速开始](#快速开始) · [完整随访体验](#完整随访体验) · [前端实拍](#前端实拍) · [架构与代码入口](#架构与代码入口) · [开发与验收](#开发与验收)

## 医护审核实拍

医生打开待审核随访，可以并排核对 Agent 原始候选与本版草稿。下例中，随访员改写了标题和患者须知，日期和出处保持原样。点击「定位原文」可在上下文中查看高亮引文。

![医生对照 Agent 原始候选与人工改写后的复诊草稿](docs/images/agent-review/comparison.png)

<details>
<summary>查看候选处理、引文高亮与手机端审核</summary>

随访员核对两份资料提取的复诊和待查结果。填入草稿后可继续修改，保存才计为采纳。

![候选、逐字引文和草稿编辑区](docs/images/agent-review/draft.png)

![在原文中高亮 Agent 引用的部分](docs/images/agent-review/quotation.png)

<img src="docs/images/agent-review/mobile.png" width="340" alt="手机端按顺序展示原始候选和本版草稿">

</details>

以上实拍来自 v0.2.0 隔离环境，使用合成资料和真实 `gpt-6.2-sol`。默认部署可手工起草、审核和派发，无需模型密钥。 [体验随访](#完整随访体验) · [启用真实模型](#可选真实模型)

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

### 前置条件

准备 Git、Docker 和支持 `!reset` 与 `up --wait` 的 Docker Compose。公开镜像用于 Linux amd64，已在 Windows x64 的 Docker Desktop（Linux 容器）上验收。ARM64 和 macOS 未单独验收。镜像路线需要能访问 GitHub 与 GHCR。源码构建还需能从 Docker Hub、Alpine 软件源和语言依赖仓库下载构建输入。

| 路线 | 何时使用 |
| --- | --- |
| [拉取发布镜像](#拉取发布镜像) | 直接体验固定版本，免去应用镜像构建 |
| [从源码构建](#从源码构建) | 在发布 Tag 上自行构建，或修改检出的源码 |
| [宿主开发](CONTRIBUTING.md#宿主源码开发) | 使用 Vite 热更新、Java 断点或独立调试 Agent |

### 配置

本机合成演示可直接使用默认配置，首次启动自动建库并创建演示账号。镜像和源码两条路线使用独立的数据库卷，默认均监听 `127.0.0.1:18080`。同时运行时需为其中一套指定其他端口。需要改端口时，在运行启动命令的终端设置 `CARE_WEB_PORT`。例如 PowerShell 使用 `$env:CARE_WEB_PORT = '18082'`，POSIX shell 使用 `export CARE_WEB_PORT=18082`。

`CARE_DB_PASSWORD` 和 `CARE_DEMO_PASSWORD` 可在初始化前覆盖本机合成库的数据库密码和演示账号密码。人工随访可直接体验。希望启用 Agent 时，再按[可选真实模型](#可选真实模型)配置密钥文件与模型名。

### 启动

#### 拉取发布镜像

首次安装从空目录开始。在 [Releases](https://github.com/WangJinyangX/CareContinuo/releases) 选择一个非草稿、非预发布的正式版本，记下其完整 Tag（例如 `v0.2.1`）。确认该 Release 提供 `compose.release.yaml`、`images.json` 和 `SHA256SUMS`。以下命令只使用一次选定的 Tag，不混用不同版本的附件。已有实例先按[升级现有实例](#升级现有实例)备份并验证恢复。

**Linux / macOS（终端）**

```sh
printf '输入已选定的 Release Tag: '
read -r VERSION
git clone --branch "$VERSION" --depth 1 https://github.com/WangJinyangX/CareContinuo.git "CareContinuo-$VERSION" && cd "CareContinuo-$VERSION"
```

克隆和进入目录成功后，再执行下载：

```sh
(
  set -e
  BASE="https://github.com/WangJinyangX/CareContinuo/releases/download/$VERSION"
  for file in compose.release.yaml images.json SHA256SUMS; do
    curl -fL "$BASE/$file" -o "$file"
  done
  printf '三个发布附件均已下载。\n'
)
```

只有下载命令正常结束并显示「三个发布附件均已下载」才继续核对 SHA-256。下面自动选择 Linux 的 `sha256sum` 或 macOS 的 `shasum`，且要求两份附件各有唯一一条有效的校验记录：

```sh
(
  set -e
  for file in compose.release.yaml images.json; do
    line=$(awk -v name="$file" '
      $2 == name { count++; hash = $1; valid = (NF == 2 && length($1) == 64 && $1 ~ /^[[:xdigit:]]+$/) }
      END {
        if (count != 1 || !valid) exit 1
        printf "%s  %s\n", hash, name
      }' SHA256SUMS)
    if command -v sha256sum >/dev/null 2>&1; then
      printf '%s\n' "$line" | sha256sum -c -
    else
      printf '%s\n' "$line" | shasum -a 256 -c
    fi
  done
  printf '两份安装附件均已通过校验。\n'
)
```

如果下载或校验命令失败，或者未显示最后的两份附件校验成功提示，请停止安装，不执行后续启动命令。

**Windows（PowerShell）**

```powershell
$version = Read-Host '输入已选定的 Release Tag'
git clone --branch $version --depth 1 https://github.com/WangJinyangX/CareContinuo.git "CareContinuo-$version"
if ($LASTEXITCODE -ne 0) { throw "克隆失败：$version" }
Set-Location "CareContinuo-$version" -ErrorAction Stop
$base = "https://github.com/WangJinyangX/CareContinuo/releases/download/$version"
foreach ($file in 'compose.release.yaml','images.json','SHA256SUMS') {
    curl.exe -fL "$base/$file" -o $file
    if ($LASTEXITCODE -ne 0) { throw "下载失败：$file" }
}
foreach ($file in 'compose.release.yaml','images.json') {
    $lines = @(Get-Content SHA256SUMS | Where-Object { $_ -match ('^[0-9a-fA-F]{64}\s+' + [regex]::Escape($file) + '$') })
    if ($lines.Count -ne 1 -or (($lines[0] -split '\s+')[0] -ne (Get-FileHash -Algorithm SHA256 -LiteralPath $file).Hash)) {
        throw "校验失败：$file"
    }
}
```

确认两个文件均通过校验；任一下载或校验失败，或缺少相应校验记录，不要继续启动。用 `git rev-parse HEAD` 核对同一 Release 的源码提交信息，并检查 `images.json` 中的镜像摘要是否与发布覆盖文件的四个 `@sha256:` 地址一致。第三方许可资料也从同一 Release 获取，文件校验值见该版 `SHA256SUMS`。

> **旧版本：** [v0.2.0 旧账号镜像兼容说明](docs/历次发布验收.md#v020-旧账号镜像获取)。旧标签的部署文件仍位于发布时的路径，请以对应标签 README 为准；下文使用当前 `deploy/compose/` 结构。

在所选 Tag 的目录中执行：

```sh
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml config --images
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml pull
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml up --no-build --pull never --wait
```

`config --images` 应列出发布覆盖文件指定的四个镜像摘要，`pull` 成功后再启动。API 启动时由 Flyway 核对并按所选版本迁移数据库。v0.2.1 沿用 PostgreSQL 17.12 和 Flyway V19，其他版本以其发布清单为准。

#### 从源码构建

按上节对应系统的命令选择正式 Tag 并执行克隆、进入目录的步骤即可；Windows 只执行到 `Set-Location`，无需下载或使用发布镜像覆盖文件。开发最新版时可直接检出主分支，按本节构建该提交的源码。然后执行：

```sh
docker compose -p carecontinuo-source up --build --wait
```

Compose 按当前检出的文件构建应用和数据库镜像。本机已有源码改动时，可在相应仓库根目录直接运行最后一行。

当前主分支的 API、Agent、Web、PostgreSQL 构建配方将所有基础镜像 `FROM` 固定为 OCI 索引摘要；新增的固定摘要取自 v0.2.1 实际发布候选的历史构建记录，原标签和已发布镜像保持不变。基础镜像、语言依赖锁和远程固定输入不等于整个构建可逐字复现：例如 Alpine 软件索引和 Maven 下载仍依赖外部服务。需要精确获得已发布制品时，请使用[发布镜像路线](#拉取发布镜像)。[构建来源与复核](docs/历次发布验收.md#v021-发布后维护复核与构建输入定稿)。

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

### 常见问题

- **页面打不开。** 如果设置过 `CARE_WEB_PORT`，用该端口访问。镜像路线在检出目录运行 `docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml ps`，检查四个服务是否健康。同一命令将 `ps` 换成 `logs api postgres web` 可查看初始化和就绪日志。
- **源码构建卡在下载。** 若 `apk` 获取索引失败，或 Maven 报 `Remote host terminated the handshake`，检查 Docker 构建环境到 Alpine 软件源和 Maven Central 的 TLS 和代理配置。只想体验正式版本时，可使用上面的固定摘要镜像。
- **重启后看不到先前的记录。** 核对项目名和原数据库卷，再按[停止与数据](#停止与数据)操作。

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

「原样采用」只表示保留了模型提供的字段与引用。复诊科室、完成期限等仍需医护确认。人工重拟的版本不会继承旧版候选，患者和跨科室接手人看不到原始候选。详情见[采纳与审核](docs/技术方案与开发计划.md#agent-采纳与审核)。

## 前端实拍

以下实拍采集于 **2026-11-22**，界面对应前端改版 `b0f2d91`，已随 **v0.1.1** 发布。截图使用隔离数据库和合成账号采集。 [前端改版提交](https://github.com/WangJinyangX/CareContinuo/commit/b0f2d918fb6467d709970aa836744a092bc7824b) · [v0.1.1 发布页](https://github.com/WangJinyangX/CareContinuo/releases/tag/v0.1.1) · [早期原文定位](docs/images/workspace-redesign/staff-source-review.webp) · [v0.1.0 随访实拍](docs/images/revisit-demo.png) · [合成预生产人员管理](docs/images/staff-admin-demo.png)

![新版诊程桥登录页，左侧显示门诊、出院随访和复诊导视，右侧为登录表单](docs/images/workspace-redesign/login.webp)

<details>
<summary>查看患者首页与核实结果</summary>

患者首页显示刚预约的复诊及待完成随访。

![患者工作台显示实际预约、待完成随访和快捷导航](docs/images/workspace-redesign/patient-workspace.webp)

患者在手机上查看已核实的随访、复诊接诊记录及反馈。

![手机端随访详情显示医护已核实及关联复诊接诊完成](docs/images/workspace-redesign/patient-verified.webp)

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
- **医护工作台**支持接诊状态筛选、分页、随访审核与跨科室交接。 [模块边界与状态流转](docs/技术方案与开发计划.md#多科室工作台的模块边界)
- **Agent 回归**覆盖原样和修改后采纳、并发重复保存、出处定位及角色可见性。模型输出质量与业务流程分开评测。 [评测与成本](docs/Agent评测与成本.md) · [浏览器用例](web/tests/agent.spec.ts)
- **v0.2.1 工程迁移与发布验收**：按业务归类前端组件，解耦通知查询与投递，统一部署入口，保留数据库迁移和业务契约。标准源码 CI、四镜像匿名拉取、独立空库启动与旧库恢复通过；精确候选 38/38 浏览器回归通过（模型夹具）；另用真实 `gpt-6.2-sol` 完成三次代表性合成请求，3/3 通过（就绪、无需行动、冲突阻断），不代表全量模型质量评测。发布后原日常编排另行完成两轮启动及一次全停直接启动复验；不将其作为本次候选或真实医院验收。 [发布与验收记录](docs/历次发布验收.md#v021-工程迁移与发布验收)

仓库使用 Dependabot、CodeQL 和密钥扫描。发现潜在漏洞时，请按[安全政策](SECURITY.md)私密报告。 [发布后安全复验](docs/历次发布验收.md#发布后安全复验)

更多记录见[预生产部署与验收](docs/预生产部署与验收.md)、[产品验收复盘](docs/六项产品需求验收与复盘.md)和[历次发布验收](docs/历次发布验收.md)。

### 停止与数据

沿用启动时的项目名及编排文件。停止保留数据库卷，镜像和源码路线分别使用 `carecontinuo-image_pgdata` 与 `carecontinuo-source_pgdata`。

```sh
# 镜像路线
docker compose -p carecontinuo-image -f compose.yaml -f compose.release.yaml stop
# 源码路线
docker compose -p carecontinuo-source -f compose.yaml stop
```

启用真实模型后，在对应停止命令的 `stop` 前加上 `-f deploy/compose/live.yaml`，并保留 `CARE_OPENAI_KEY_FILE` 的设置。

### 升级现有实例

1. 记录原 Compose 项目名、数据库卷、端口及配置。切换前按[日常容器备份与恢复](#日常容器备份与恢复)备份 PostgreSQL，并验证备份可恢复。
2. 从 [Releases](https://github.com/WangJinyangX/CareContinuo/releases) 选定明确的目标正式版本，按[首次安装](#拉取发布镜像)取得同一 Tag 的 `compose.yaml` 和已核验的 Release 覆盖文件、镜像清单及校验值；先完成获取和校验，不要用新项目名启动已有业务数据。沿用原项目名、数据库卷和本机配置。启用真实模型的实例继续叠加目标 Tag 自带的真实模型覆盖文件（当前结构为 `deploy/compose/live.yaml`）。若本次切换模型网络的配置，可在备份后用原编排执行不带 `-v` 的 `down`，让 Compose 重建网络并保留数据卷。
3. 按[镜像安装命令](#拉取发布镜像)拉取和启动，将示例 `-p carecontinuo-image` 换成原项目名。API 启动时通过 Flyway 核对并按需迁移至目标版本要求的数据库架构。确认四个服务健康，并读取升级前已有的预约和随访。需要回退时，使用迁移前备份及对应的应用版本。 [v0.2.1 旧库恢复与升级验收](docs/历次发布验收.md#v021-工程迁移与发布验收) · [历史 V18 升级验收](docs/历次发布验收.md#v016-agent-评测与发布验收)

### 日常容器备份与恢复

以下命令适用于默认镜像项目 `carecontinuo-image`。项目名为 `carecontinuo` 或其他名称时，对应替换容器名前缀。备份前记录当前发行版、镜像摘要和配置文件。选择维护时段停止 Web 和 API，保留 PostgreSQL 运行。在仓库外的备份目录执行命令，每次备份使用独立的主机文件名。

```sh
docker stop carecontinuo-image-web-1 carecontinuo-image-api-1
docker start carecontinuo-image-postgres-1
docker exec carecontinuo-image-postgres-1 pg_dump -U carecontinuo -d carecontinuo -Fc "--exclude-table-data=spring_session*" -f /tmp/carecontinuo-backup.dump
docker cp carecontinuo-image-postgres-1:/tmp/carecontinuo-backup.dump ./carecontinuo-before-upgrade.dump
docker exec carecontinuo-image-postgres-1 psql -X -v ON_ERROR_STOP=1 -U carecontinuo -d carecontinuo -c "SELECT version FROM flyway_schema_history WHERE success ORDER BY installed_rank DESC LIMIT 1; SELECT count(*) FROM appointment; SELECT count(*) FROM followup_task;"
```

逐条执行，遇到错误先排查。记录备份时的 Flyway 版本、预约数和随访数。备份保留业务数据，排除登录会话数据，恢复后需要重新登录。将备份文件的 SHA-256 与文件一同保存，PowerShell 可用 `Get-FileHash ./carecontinuo-before-upgrade.dump`，Linux 可用 `sha256sum ./carecontinuo-before-upgrade.dump`。

恢复前核对 SHA-256。在备份对应版本的编排目录执行以下命令，将备份文件替换为实际路径。使用未占用的项目名及全新数据库卷，示例为 `carecontinuo-restore` 和 `carecontinuo-restore_pgdata`。沿用原数据库配置，先只启动 PostgreSQL。

```sh
docker compose -p carecontinuo-restore -f compose.yaml -f compose.release.yaml pull postgres
docker compose -p carecontinuo-restore -f compose.yaml -f compose.release.yaml up --no-build --wait postgres
docker cp "/path/to/carecontinuo-before-upgrade.dump" carecontinuo-restore-postgres-1:/tmp/carecontinuo-backup.dump
docker exec carecontinuo-restore-postgres-1 pg_restore -U carecontinuo -d carecontinuo --single-transaction /tmp/carecontinuo-backup.dump
docker exec carecontinuo-restore-postgres-1 psql -X -v ON_ERROR_STOP=1 -U carecontinuo -d carecontinuo -c "SELECT version FROM flyway_schema_history WHERE success ORDER BY installed_rank DESC LIMIT 1; SELECT count(*) FROM appointment; SELECT count(*) FROM followup_task;"
```

与备份时的结果对照。仅做恢复演练时，核对后用相同的 Compose 参数执行 `stop`。需要恢复服务时，先释放原 Web 端口，再用相同的恢复项目名、备份对应版本的编排和原本机配置执行 `pull` 和 `up --no-build --wait`，两条命令均省略末尾的 `postgres`。原实例启用了真实模型时，继续叠加备份版本自带的真实模型覆盖文件（当前结构为 `deploy/compose/live.yaml`）。确认四个服务健康并登录核对已有预约及随访，保留原项目数据库卷以便回查。

[需求文档](docs/需求文档.md) · [贡献指南](CONTRIBUTING.md) · [GitHub Issues](https://github.com/WangJinyangX/CareContinuo/issues) · [安全政策](SECURITY.md) · [项目 MIT 许可证](LICENSE) · [Maven Wrapper 许可](.mvn/wrapper/LICENSE) · [Maven Wrapper 声明](.mvn/wrapper/NOTICE)
