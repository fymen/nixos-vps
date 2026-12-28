# nixos-vps 维护约定

Oscar 决定需求、取舍、授权和发布。默认简体中文，文档使用 Org-mode。先读 README.org、docs/architecture.org，执行 git status、git diff --stat、git diff --cached --stat，保留他人修改。

- 仅维护本仓库三台 NixOS VPS。明确目标主机、非目标、可验证验收条件；共享模块或锁文件改动核对全部主机。
- KISS、YAGNI、DRY，优先原生 NixOS 模块、现有工具和上游方案；不另建 Controller、数据库、调度系统或不必要的脚本。知识、测试和决策随仓库演进。
- 先核对真实需求，使用最小变更、独立分支、可复现检查；调查任务不修改代码。交付区分求值、检查、系统构建、激活、实际运行结果。
- 不写入密码、令牌、密文、私有地址、运行时日志或凭证文件。保留 stateVersion、硬件标识、SSH/firewall/网络/发布语义，除非本次任务明确授权修改。
- 当前仅候选开发与非部署 CI。仅在 Oscar 明确授权自动合并、独立 Reviewer PASS、最新 CI 全绿且实际 main 保护门禁验收通过时允许自动合并；门禁或高风险变更保留人工决定。禁止部署、重启、SSH 改动、更新 Comin 发布地址、启用服务或跨仓库写入。生产仍沿用现有发布源。
- Issue 标签不是授权。开发、提交、推送 Draft PR 需 Oscar 明确授权；默认合并须单独确认；仅符合 [[file:docs/merge-gate.org][自动合并门禁]] 的明确授权是例外。生产移交和发布必须单独确认。不得通过删减验收项掩盖故障。
