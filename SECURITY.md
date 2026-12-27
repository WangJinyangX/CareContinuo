# 安全政策

## 报告安全问题

通过 [GitHub 私密漏洞报告](https://github.com/WangJinyangX/CareContinuo/security/advisories/new) 联系维护者。请描述受影响的提交或分支、组件、影响范围及使用合成数据的最小复现。凭据、真实病历和个人信息应从附件、日志和截图中移除。一般功能建议可以使用仓库 Issue。

维护者会核实报告、与报告人协调修复和披露，再通过 GitHub 通知受影响的使用者。

## 安全维护范围

安全维护覆盖 `main` 和最新稳定发布版。修复在 `main` 上维护，使用发布镜像的用户可通过 GitHub Releases 升级至包含修复的版本。报告镜像中的问题时，请附 Release 版本及镜像摘要。 [最新稳定发布版](https://github.com/WangJinyangX/CareContinuo/releases/latest)

## 可验证的使用范围

本项目提供本机合成数据演示及合成数据预生产。Web 绑定 `127.0.0.1`，Java API、数据库和 Agent 在容器网络内运行。真实模型密钥通过只读文件挂载到 Agent，测试与 CI 使用模型替身。演示角色账号和默认演示密码仅限本地演示场景。

预生产入口仅开放环回 HTTPS，工作人员使用 Keycloak 和 MFA，应用按当前角色、科室和对象归属检查授权。管理指标不经过浏览器入口。请按[预生产验收](docs/预生产部署与验收.md#验收证据)核对本版检查范围，并在 [GitHub Actions](https://github.com/WangJinyangX/CareContinuo/actions) 查看对应提交的运行结果。院内身份、真实病历、模型数据边界和现场安全评审需在正式部署前完成。
