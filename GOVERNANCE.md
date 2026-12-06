<!-- BEGIN GENERATED: repository-governance -->
# evidence 仓库治理声明（生成区）

- 治理版本：`2.0.0`
- repo_id：`evidence`（profile `rust-module`）
- canonical：GitHub `bytechainx/evidence`（repository_id 1380011259，默认分支 `main`）
- mirror：GitLab `infra/evidence`（project_id 7，github_to_gitlab）
- CI/CD 平台：GitLab Only（Verified Before Push，禁止双 pushurl 与直推 main）
- policy_id：`repository-governance`
- 适用检查项（10）：`repository_identity`、`branch_policy`、`ci_authority`、`mirror_configuration`、`verified_before_push`、`promotion_isolation`、`cargo_format`、`cargo_clippy`、`cargo_test`、`cargo_doc`
- 输入摘要：`c1523008fbb6`（registry+profile+policy sha256）

> 本区由 `scripts/gen-governance-docs.mjs` 生成，禁止手工编辑；变更走中央治理升级 MR。
<!-- END GENERATED: repository-governance -->

## 受控双 App 试点

本仓属于 [Owner 批准](https://github.com/ZoneCNH/workspace/issues/1645#issuecomment-7444452434)的双边界试点。操作按[特性 037 切换与回滚手册](https://github.com/ZoneCNH/workspace/blob/main/specs/features/037-global-git-cicd-governance-v2/runbooks/cutover-and-rollback.md)第 4.1 节执行。

- App A `6072688` 负责候选引用与 Evidence Gate；App B `6077359` 负责受控主干晋升，当前访问范围仅为批准的 `ZoneCNH/workspace` 和 `bytechainx/evidence`。
- 2026-12-06，控制项目 `62` 已注入 App B 凭据。[自检流水线 `4750`](https://git.xhyperium.com/xhyperium/promotion-control/-/pipelines/4750)及 [Job `54724`](https://git.xhyperium.com/xhyperium/promotion-control/-/jobs/54724)成功，隔离自检为 `PASS`；该自检仅执行只读验证。
- 本仓 App B installation `189495902` 的单仓只读探测成功，临时安装令牌已撤销。
- 精确 SHA 晋升及其独立 Owner 审批、旧 PAT 远端吊销、权限对抗、7 天观察窗口与 T022 最终全局验收仍需真实回执。

本候选仅登记试点配置与操作入口，不表示已切换主干权限或已完成晋升。
