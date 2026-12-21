# One-Mind Vault 规范（VAULT_SPEC）

- 文档版本：`1.0.0-draft`（M0 冻结候选）
- 状态：待人类审阅定稿；定稿后原样落入 `one-mind/spec/VAULT_SPEC.md`
- 适用对象：`mind-core`（解析/校验/路由/时间覆盖）、`mind-index`（索引）、`mind-cli`（写入）
- 规范用语：**MUST / MUST NOT / SHOULD / MAY** 按 RFC 2119 解释。

---

## 1. 范围

本规范定义 One-Mind Vault（以下简称 Vault）的：

1. 标准目录布局与本地派生目录；
2. 通用 Frontmatter 信封（Envelope）、ID 规则、时间格式、`[[Wikilinks]]` 约定；
3. 4 类核心认知文件的 YAML Frontmatter Schema：`goal` / `decision` / `handoff` / `session`；
4. 2 类支撑文件 Schema：`knowledge`（常青知识卡）与 `secret`（SOPS+age 密文元数据）；
5. 时间覆盖机制（Temporal Supersession）；
6. `sessions/` 按 actor 分片命名规则与主仓轻量化红线；
7. 校验规则与错误码（M1 契约单测断言依据）。

Vault 是**人类可读的真相层**（Obsidian 可直接打开、编辑、双链浏览）；`.onemind/` 是**本地派生层**，永不入 Git。任何模型通过 MCP 看到的内容，都是本规范定义的结构化投影。

---

## 2. 目录布局

```text
<vault-root>/
├── goals/
│   └── <project>.md                      # 目标对齐卡，每项目每 Vault 恰好 1 份
├── decisions/
│   └── ADR-<NNNN>-<slug>.md              # 架构/产品决策记录（ADR）
├── handoffs/
│   └── <project>.md                      # 项目续跑快照，每项目每 Vault 恰好 1 份（就地更新）
├── sessions/
│   └── <YYYY-MM>/
│       └── <ts>-<user>-<model>-<shortid>.md   # 按 actor 分片、只新增不改旧
├── knowledge/
│   ├── <slug>.md                         # 常青知识卡
│   └── assets/                           # 可选：图片/附件（单文件 ≤ 2 MiB）
├── secrets/
│   └── <name>.enc.yaml                   # SOPS+age 密文（M2 启用；严禁明文）
├── private/                              # 人类私有区：对所有模型工具不可见（硬红线）
├── assets/                               # 可选：Vault 级附件
├── .sops.yaml                            # 可选：SOPS 创建规则（M2）
├── .gitignore
└── .onemind/                             # 本地派生与运行态，必须写入 .gitignore
    ├── index.db                          # SQLite FTS5 + 元数据 + 双链图谱（可随时重建）
    ├── journal/                          # 多文件写操作的前置日志（崩溃恢复）
    ├── idempotency/                      # 写工具幂等键 → 结果映射
    ├── locks/                            # 进程间写锁
    └── state.json                        # 同步游标/上次索引时间等本地状态
```

规则：

- Vault 根下**只允许**上述顶层条目（外加 `.git`）。`onemind init` 负责创建空目录与 `.gitignore`。
- `.gitignore` MUST 至少包含：
  ```gitignore
  .onemind/
  .obsidian/workspace*.json
  *.tmp
  *.swp
  .DS_Store
  ```
- `.onemind/` 内所有文件 MUST NOT 进入 Git；删除 `.onemind/index.db` 后，`mind-index` MUST 能从 Markdown 全量重建。
- `private/` 内的文件不要求遵循本规范的 Frontmatter；但**任何模型工具**（`mind_read` / `mind_search` / `mind_align` / `mind_resume` / `mind_log_session` / `mind_checkpoint` / `mind_propose_decision` / `mind_secret_list`）MUST 拒绝访问，返回 `E_PRIVATE_DENIED`。
- `secrets/**` 只存密文；内容类工具 MUST 拒绝读取/索引（`E_SECRET_EXPOSURE_BLOCKED`）；仅 `mind_secret_list` 可读取顶层元数据与 `data` 键名（见 §5.6）。

---

## 3. 通用约定

### 3.1 编码与换行

- 所有文本文件 MUST 为 UTF-8（无 BOM）、LF 换行、文件末尾有换行符。
- Frontmatter MUST 位于文件字节 0 处，由两行 `---` 包裹；YAML 采用 1.2 子集：**禁止**锚点/别名（`&`/`*`）、自定义标签（`!`）、重复键。时间值 MUST 用带引号或不带引号的完整 RFC 3339 字符串（解析器按字符串处理，禁止 YAML 隐式日期）。

### 3.2 标识符（ID）

| 类型 | ID 格式 | 文件名 | 唯一性范围 |
| --- | --- | --- | --- |
| goal | `goal-<project>` | `goals/<project>.md` | 每 Vault 唯一 |
| decision | `ADR-<NNNN>`（4 位零填充，`0001`–`9999`） | `decisions/ADR-<NNNN>-<slug>.md` | 每 Vault 唯一、单调递增、永不复用 |
| handoff | `handoff-<project>` | `handoffs/<project>.md` | 每 Vault 唯一 |
| session | `sess-<ts>-<user>-<model>-<shortid>` | `sessions/<YYYY-MM>/<ts>-<user>-<model>-<shortid>.md` | 每 Vault 唯一 |
| knowledge | `know-<slug>` | `knowledge/<slug>.md` | 每 Vault 唯一 |
| secret | `secret://<vault>/<name>` | `secrets/<name>.enc.yaml` | 每 Vault 唯一 |

- ID 一旦写入 **MUST NOT 修改**；修改内容不修改 ID（`superseded_by` 除外，见 §6）。
- 正则（RE2 风格，契约测试逐条断言）：
  - `<project>`、`<slug>`、`<user>`：`^[a-z0-9]+(?:-[a-z0-9]+)*$`，长度 1–48（`<user>` 上限 32）
  - `<model>`：`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`，长度 1–48（允许 `.`，如 `claude-opus-4-6`、`gemini-2.5-pro`）
  - `<shortid>`：`^[0-9a-f]{4}$`（4 位小写十六进制随机）
  - `<name>`（secret）：`^[a-z0-9]+(?:-[a-z0-9]+)*$`，长度 1–48
  - `<vault>`（Vault 名）：`^[a-z0-9][a-z0-9-]{0,31}$`
- 文件名与 Frontmatter 中的 `id` MUST 一致；不一致 → `E_FILENAME_ID_MISMATCH`。
- `<project>` 为 `*` 仅允许用于 `decision`（联邦级决策）与 `knowledge`（跨项目知识）；`goal` / `handoff` / `session` 禁止 `*`。

### 3.3 时间格式

- `created_at` / `updated_at` / `decided_at` / `superseded_at` / `ts` / `rotated_at`：**RFC 3339 UTC，秒精度**，格式 `YYYY-MM-DDTHH:MM:SSZ`（例：`2026-12-21T09:58:49Z`）。
- 日期字段（如里程碑 `due`）：`YYYY-MM-DD`。
- `sessions/` 文件名中的 `<ts>`：UTC `YYYYMMDD-HHMM`（分钟精度），例：`20261221-1720`；`sessions/` 子目录 `<YYYY-MM>` 与 `<ts>` 的 UTC 年月 MUST 一致。
- 服务端生成时间时 MUST 取 UTC；`mind_log_session` 允许客户端传 `ts`，但 MUST 规范化为 UTC 秒精度并校验与文件名一致。

### 3.4 Frontmatter 通用信封

所有 Markdown 认知文件（`goal` / `decision` / `handoff` / `session` / `knowledge`）MUST 包含以下字段：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `schema_version` | int | 是 | 固定 `1` |
| `id` | string | 是 | 见 §3.2 |
| `type` | enum | 是 | `goal` \| `decision` \| `handoff` \| `session` \| `knowledge` |
| `title` | string | 是 | 1–200 字符 |
| `status` | enum | 是 | 取值随类型受限，见 §3.5 |
| `project` | string \| null | 是 | 项目 slug；`decision` 允许 `"*"`；`knowledge` 允许 `"*"` 或 `null` |
| `created_at` | RFC3339 | 是 | 首次创建时间 |
| `updated_at` | RFC3339 | 是 | 最近一次 One-Mind 写入时间；`>= created_at` |
| `revision` | int | 是 | 从 1 起，每次 One-Mind 成功写入 +1；人类在 Obsidian 编辑不强制递增（ETag 才是权威，见 §3.7） |
| `author` | string | 是 | 最近写入者 user slug |
| `author_model` | string | 是 | 最近写入模型 slug；人类编辑可写 `human` |
| `tags` | string[] | 否 | 默认 `[]`；元素为小写 kebab slug，≤ 20 个 |

- `type` MUST 与文件所在目录对应：`goals/`→`goal`，`decisions/`→`decision`，`handoffs/`→`handoff`，`sessions/`→`session`，`knowledge/`→`knowledge`。
- 未在本规范列出的额外 Frontmatter 字段：MUST 保留、不得丢弃（前向兼容），但 `mind-core` 校验器 SHOULD 给出 `W_UNKNOWN_FIELD` 警告。MCP 写工具**不写**未知字段。

### 3.5 `status` 允许值与通用语义

| 值 | 语义 | 默认进入 `mind_align` / `mind_resume` / `mind_search`？ |
| --- | --- | --- |
| `active` | 当前有效真相 | 是 |
| `draft` | 草案/提议，尚未被采纳 | 否（`include_drafts: true` 或显式 `status` 过滤时可见） |
| `superseded` | 已被更新文档取代 | 否（`include_superseded: true` 或显式 `status` 过滤时可见） |
| `archived` | 主动归档/退役 | 否（显式 `status` 过滤时可见） |

各类型允许的 `status`：

- `goal`：`active` \| `draft` \| `archived` \| `superseded`（`superseded` 时必须有 `superseded_by` + `superseded_at`）
- `decision`：`active` \| `draft` \| `archived` \| `superseded`（`superseded` 时必须有 `superseded_by` + `superseded_at`）
- `handoff`：`active` \| `archived`（禁止 `superseded` / `draft`）
- `session`：`active` \| `archived`（禁止 `superseded` / `draft`）
- `knowledge`：`active` \| `draft` \| `archived` \| `superseded`（`superseded` 时必须有 `superseded_by` + `superseded_at`）

### 3.6 `[[Wikilinks]]` 约定

- 语法（CommonMark 正文内）：
  - `[[target]]`、`[[target|显示文本]]`、`[[target#标题]]`、`[[target#^块ID]]`
- `target` 解析规则（按顺序）：
  1. 若含 `:` 前缀且前缀是已挂载 Vault 名：`[[<vault>:<target>]]` → 指定 Vault 内解析；
  2. 若 `target` 以已知 ID 前缀开头（`ADR-`、`goal-`、`handoff-`、`sess-`、`know-`）→ 按 `id` 解析；
  3. 否则按 **Vault 相对路径**解析，省略 `.md` 后缀，使用 `/` 分隔（例：`[[decisions/ADR-0007]]`）。
- 解析作用域：显式 `<vault>:` > 当前 Vault > 按联邦优先级（见 `FEDERATION_AND_SYNC.md` §6）在所有可读 Vault 中查找；多个不同 `id` 命中 → 视为未解析（索引标记 `unresolved`，不报错、不阻断写入）。
- 链接同时从正文与以下结构化字段抽取：`supersedes`、`superseded_by`、`sources`、`session_refs`。
- 链接到 `private/**` 或 `secrets/**`：索引 MUST NOT 暴露其存在或标题，统一按未解析处理。
- 外链用标准 Markdown `[text](https://...)`；图片可放 `assets/` 或 `knowledge/assets/`。

### 3.7 原子写与 ETag

- 所有由 One-Mind 发起的文件写入 MUST 采用：同目录临时文件（`.<name>.tmp-<rand>`）→ 写入 → `fsync` → `rename` 覆盖目标 → `fsync` 目录。任何时刻不得出现半写文件。
- 多文件操作（仅 `mind_propose_decision` 的「新建 ADR + 标记被取代 ADR」）：
  1. 先写 `.onemind/journal/<op-id>.json`（记录操作、目标路径、旧/新 ETag、待写内容哈希）；
  2. 先写新 ADR（`active`），再逐个更新被取代 ADR 为 `superseded`；
  3. 全部 rename 完成后删除 journal 条目；
  4. 崩溃恢复：启动或下次写入前扫描 journal，若新 ADR 已存在而旧 ADR 尚未标记 → 继续完成标记；若新 ADR 未落盘 → 回滚清理临时文件。顺序保证「旧决策仍 active」优于「旧决策被标记但新决策缺失」。
- **ETag** = `"sha256:" + lowercase_hex(sha256(文件完整字节))`，对磁盘上的原始字节计算（含 Frontmatter 与正文）。人类在 Obsidian 的任何改动都会改变 ETag。
- **`revision`** 是 Frontmatter 中的可读整数，由 One-Mind 写入时 `prev + 1`；它**不是**并发控制依据，**ETag 是唯一权威**。乐观锁校验一律比较 ETag。
- 写入顺序（`pull_before_write = true` 时）：拉取/rebase → 重新读取目标文件并校验 ETag → 原子写 → 提交 → 推送（推送失败不阻塞本地成功，见同步规范）。

---

## 4. 四类核心 Frontmatter Schema

以下每类均包含 §3.4 的通用信封字段，表中只列**类型专有字段**。

### 4.1 Goal（目标对齐卡）`goals/<project>.md`

- `id`：`goal-<project>`；`type: goal`；每 Vault 每项目恰好 1 份。
- 用途：项目北极星、里程碑、明确不做（Non-goals）与约束；任何模型开新会话时由 `mind_align` / `mind_resume` 首先加载，防止目标漂移。

| 字段 | 类型 | 必填 | 约束/说明 |
| --- | --- | --- | --- |
| `north_star` | string | 是 | 1–280 字符，一句话目标 |
| `owner` | string | 是 | user slug |
| `milestones` | array | 是 | 可为 `[]`；元素见下 |
| `non_goals` | string[] | 是 | 可为 `[]`；每条 ≤ 280 字符 |
| `constraints` | string[] | 否 | 默认 `[]`；每条 ≤ 280 字符 |

`milestones[]` 元素：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 是 | `^[A-Za-z0-9_-]{1,16}$`（如 `M0`），卡内唯一 |
| `title` | string | 是 | ≤ 120 字符 |
| `status` | enum | 是 | `done` \| `active` \| `planned` |
| `due` | date | 否 | `YYYY-MM-DD` |

正文：可选叙述（背景、路线图说明、决策索引链接）。机器读取只依赖 Frontmatter。

示例：

```markdown
---
schema_version: 1
id: goal-one-mind
type: goal
title: One-Mind 项目目标
status: active
project: one-mind
created_at: 2026-12-21T09:58:49Z
updated_at: 2026-12-21T09:58:49Z
revision: 1
author: dick
author_model: claude-opus-4-6
tags: [one-mind, m0]
north_star: 让任意模型、任意设备、任意成员在 3 秒内接续同一份项目记忆与目标。
owner: dick
milestones:
  - id: M0
    title: 协议契约与架构冻结
    status: active
    due: 2026-12-24
  - id: M1
    title: Rust 单二进制地基与跨模型续跑 MVP
    status: planned
non_goals:
  - 不做跨设备远程唤醒与 RPC 调度（留给 A2A-Link）
  - 不把原始全量对话写入主 Git 仓
constraints:
  - 单二进制、冷启动 < 50ms、离线优先
---

## 背景

详见 [[decisions/ADR-0001]]。
```

### 4.2 Decision（ADR）`decisions/ADR-<NNNN>-<slug>.md`

- `id`：`ADR-<NNNN>`；`type: decision`；编号在目标 Vault 内单调递增、永不复用。
- 用途：记录已拍板的架构/产品/流程决策，并支持时间覆盖（§6）。

| 字段 | 类型 | 必填 | 约束/说明 |
| --- | --- | --- | --- |
| `decided_at` | RFC3339 | 是 | 决策生效时间 |
| `deciders` | string[] | 是 | 至少 1 个 user slug |
| `decision` | string | 是 | 1–1000 字符，**已选方案的一句话陈述**（机器读取摘要） |
| `context` | string | 是 | 1–8000 字符，背景与问题 |
| `consequences` | string | 是 | 1–8000 字符，后果与影响 |
| `alternatives` | array | 否 | `{option: string(≤500), why_rejected: string(≤1000)}`，≤ 20 项 |
| `supersedes` | string[] | 否 | 被本决策取代的 `ADR-*` 列表，≤ 20；默认 `[]` |
| `superseded_by` | string | 条件必填 | `status: superseded` 时必填，`^ADR-[0-9]{4}$` |
| `superseded_at` | RFC3339 | 条件必填 | `status: superseded` 时必填，`>= decided_at` |

- `project`：项目 slug，或 `"*"` 表示联邦级/跨项目决策。
- 正文建议结构：`## Context` / `## Decision` / `## Consequences` / `## Alternatives`；Frontmatter 为机器真相，正文供人阅读与评审。
- 文件名 `<slug>`：由标题生成的 kebab slug（≤ 48 字符，冲突时追加 `-2` 等）；改名不改变 ID。
- `mind_propose_decision` 创建的新 ADR 默认 `status: active`。

示例：

```markdown
---
schema_version: 1
id: ADR-0001
type: decision
title: One-Mind 采用 Rust 单二进制与标准 Git 同步底座
status: active
project: one-mind
created_at: 2026-12-21T09:51:50Z
updated_at: 2026-12-21T09:51:50Z
revision: 1
author: dick
author_model: claude-opus-4-6
tags: [architecture, rust, sync]
decided_at: 2026-12-21T09:51:50Z
deciders: [dick]
decision: 采用 Rust Workspace 产出单二进制 onemind，同步层抽象为 SyncBackend，V1 默认标准 Git 协议实现。
context: 需要在 Claude / Gemini / GPT / Codex 之间无缝续跑，且要求轻快、离线优先、可自托管。
consequences: 需维护 Rust 工具链与 Git 运行时；不依赖任何特定 Git 托管厂商 API。
alternatives:
  - option: TypeScript / Node.js
    why_rejected: 需要 Node 运行时，冷启动与分发体积不符合轻快硬指标。
  - option: 绑定 GitHub API
    why_rejected: 厂商锁定，无法平滑迁移到 Forgejo / Gitea / GitLab / 裸仓。
supersedes: []
---

## Context
...
```

### 4.3 Handoff（项目续跑快照）`handoffs/<project>.md`

- `id`：`handoff-<project>`；`type: handoff`；每 Vault 每项目恰好 1 份，**就地更新**（历史由 Git 保留）。
- 用途：永远表示「当前最新态」；`mind_resume` 的核心输入。

| 字段 | 类型 | 必填 | 约束/说明 |
| --- | --- | --- | --- |
| `current_state` | string | 是 | 1–4000 字符，当前进展一段话 |
| `next_actions` | array | 是 | 可为 `[]`；≤ 20 项，见下 |
| `branch` | string \| null | 否 | 当前关键分支，≤ 200 字符 |
| `artifacts` | array | 否 | ≤ 50 项，见下 |
| `blockers` | array | 否 | ≤ 20 项，见下 |
| `verified` | string[] | 否 | 已验证结论，≤ 50 条、每条 ≤ 500 字符 |
| `open_questions` | string[] | 否 | 未决问题，≤ 50 条、每条 ≤ 500 字符 |
| `session_refs` | string[] | 否 | `sess-*` 列表，≤ 20 |

`next_actions[]`：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 是 | `^[A-Za-z][A-Za-z0-9_-]{0,15}$`，卡内唯一（如 `N1`） |
| `action` | string | 是 | 1–500 字符 |
| `priority` | enum | 是 | `P0` \| `P1` \| `P2` |
| `owner` | string | 否 | user slug |

`artifacts[]`：`{label: string(≤120), ref: string(≤1024), kind: "pr"|"file"|"branch"|"url"|"other"}`。

`blockers[]`：`{id: string(^[A-Za-z][A-Za-z0-9_-]{0,15}$), description: string(≤500), owner?: user slug}`。

- 正文：可选补充说明；机器读取依赖 Frontmatter。

### 4.4 Session（跨模型会话纪要）`sessions/<YYYY-MM>/<ts>-<user>-<model>-<shortid>.md`

- `id`：`sess-<ts>-<user>-<model>-<shortid>`；`type: session`；**只新增、永不原地修改**（`status` 从 `active` 改 `archived` 除外）。
- 用途：记录一次会话结束时的结构化纪要，承接不同模型/客户端；主仓不存原始全量对话。

| 字段 | 类型 | 必填 | 约束/说明 |
| --- | --- | --- | --- |
| `ts` | RFC3339 | 是 | 会话结束/纪要生成时间（UTC 秒精度）；其 UTC `YYYYMMDD-HHMM` 必须等于文件名 `<ts>` |
| `user` | string | 是 | user slug，必须等于文件名 `<user>` |
| `model` | string | 是 | model slug，必须等于文件名 `<model>` |
| `client` | string | 是 | 客户端标识，`^[a-z0-9][a-z0-9._-]{0,47}$`（如 `claude-code`、`cursor`、`gemini-cli`） |
| `summary` | string | 是 | 1–500 字符，本次会话摘要 |
| `key_decisions` | string[] | 是 | 可为 `[]`；每条 ≤ 500 字符 |
| `artifacts` | array | 否 | 同 §4.3 `artifacts[]` |
| `open_questions` | string[] | 否 | 每条 ≤ 500 字符，≤ 50 条 |
| `next_actions` | string[] | 否 | 每条 ≤ 300 字符，≤ 20 条 |
| `transcript_ref` | object \| null | 否 | 原始全量对话冷存引用，见下 |

`transcript_ref`：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `store` | enum | 是 | `local` \| `s3` \| `r2`（`s3`/`r2` 为 M3 预留） |
| `uri` | string | 是 | 如 `file:///home/dick/.onemind/transcripts/2026/12/xxx.jsonl.gz` 或 `s3://bucket/key` |
| `sha256` | string | 是 | `^[0-9a-f]{64}$` |
| `bytes` | int | 是 | 原始大小（≥ 0） |

- 正文由 `mind_log_session` 按固定模板生成（`## Summary` / `## Key Decisions` / `## Artifacts` / `## Open Questions` / `## Next Actions`），也可由人类在 Obsidian 补充；但**严禁**嵌入原始多轮对话全文、工具长输出或附件二进制。
- 一致性校验：`id`、文件名 `<ts>/<user>/<model>`、Frontmatter 对应字段三者 MUST 一致，否则 `E_FILENAME_ID_MISMATCH` / `E_SCHEMA_INVALID`。

### 4.5 Knowledge（常青知识卡）`knowledge/<slug>.md`（支撑类型）

| 字段 | 类型 | 必填 | 约束/说明 |
| --- | --- | --- | --- |
| `slug` | string | 是 | 必须等于文件名 stem 与 `id` 去掉 `know-` 前缀后的部分 |
| `summary` | string | 是 | 1–300 字符 |
| `confidence` | enum | 是 | `low` \| `medium` \| `high` |
| `sources` | string[] | 是 | 来源 ID（`sess-*` / `ADR-*` / `know-*`）；人类原创可为 `[]` |

- `id`：`know-<slug>`；`project` 可为 slug、`"*"` 或 `null`。
- 正文以 Markdown + `[[Wikilinks]]` 互链；图片放 `knowledge/assets/`。

### 4.6 Secret 元数据 `secrets/<name>.enc.yaml`（支撑类型，M2 启用）

不是 Markdown，不套用通用信封；文件为 SOPS 加密的 YAML：

```yaml
handle: secret://team-core/github-readonly
purpose: 读取私有仓库与 PR 状态的只读 token
owner: dick
rotated_at: 2026-12-21T00:00:00Z
format: env
data:
  GITHUB_TOKEN: ENC[AES256_GCM,data:...,iv:...,tag:...,type:str]
```

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `handle` | 是 | `secret://<vault>/<name>`，必须与路径一致 |
| `purpose` | 是 | ≤ 200 字符，供 `mind_secret_list` 展示 |
| `owner` | 是 | user slug |
| `rotated_at` | 是 | RFC 3339 UTC |
| `format` | 是 | `env` \| `raw`（`env`：`data` 的键为环境变量名） |
| `data` | 是 | 映射：键明文（环境变量名），值 MUST 为 SOPS 密文（`ENC[...]`）；空值允许 |

- 加密接收方（age 公钥/别名）配置在 Vault 根的 `.sops.yaml` `creation_rules`，**不写入**密文文件。
- 顶层元数据与 `data` 的**键名**为明文；**任何值不得为明文**。`mind_secret_list` 只读元数据与键名，绝不读取/解密 `data` 的值。

---

## 5. 校验规则（M1 契约单测依据）

校验器入口：`mind-core::validate::validate_note(path, bytes) -> Result<ParsedNote, Vec<ValidationError>>`；`mind-index` 重建索引时对每个文件执行，`mind-cli` 写入前执行。

| 错误码 | 触发条件 |
| --- | --- |
| `E_SCHEMA_INVALID` | YAML 解析失败、必填字段缺失、类型/长度/枚举/正则不符、未知必填冲突、`status` 与类型不匹配 |
| `E_FILENAME_ID_MISMATCH` | 文件名推导的 ID/`<ts>`/`<user>`/`<model>` 与 Frontmatter 不一致 |
| `E_DUPLICATE_ID` | 同一 Vault 内两个文件声明同一 `id`（含 ADR 编号重复） |
| `E_MISSING_SUPERSEDED_BY` | `status: superseded` 但缺 `superseded_by` 或 `superseded_at` |
| `E_SUPERSESSION_CYCLE` | 沿 `superseded_by` 追踪出现环，或链长 > 64 |
| `E_SUPERSESSION_TARGET_INVALID` | `supersedes` 指向不存在、非 `active`、已 `superseded`、或非 `decision` 的 ID |
| `E_SESSION_TOO_LARGE` | 会话文件总字节 > 32768（或正文 > 24576） |
| `E_PLAINTEXT_SECRET` | 非 `secrets/**` 路径的写入内容命中明文密钥模式（见 `MCP_CONTRACT.md` §6.2） |
| `E_PLAINTEXT_SECRET_VALUE` | `secrets/*.enc.yaml` 的 `data` 值不是 `ENC[...]` 密文 |
| `E_PRIVATE_DENIED` | 模型工具尝试访问 `private/**` |
| `E_SECRET_EXPOSURE_BLOCKED` | 内容类工具尝试读取/索引 `secrets/**` |

容错原则：

- **读路径**：单个文件校验失败不阻断整库；`mind-index` 记录 `errors` 表，`mind_search` 跳过该文件并在 `meta.warnings` 提示；`mind_read` 仍可返回原文但附 `validation_errors`。
- **写路径**：fail-closed，任何校验错误均不落盘。
- **人类在 Obsidian 的手工编辑**：One-Mind 永不自动改写人类文件；`onemind status`/索引重建报告不一致项，由人修正。

---

## 6. 时间覆盖机制（Temporal Supersession）

目标：新决策自动作废旧决策，确保换模型/换成员后不会被过期结论误导。

### 6.1 数据结构

- 新决策 `N` 的 `supersedes: [O1, O2, ...]` 列出它取代的旧决策。
- 被取代的旧决策 `Oi` 必须同步更新：
  - `status: superseded`
  - `superseded_by: <N.id>`
  - `superseded_at: <RFC3339，等于 N.decided_at 或写入时刻>`
  - `updated_at` 更新、`revision += 1`
- 双向一致：`N.supersedes` 含 `Oi` ⇔ `Oi.superseded_by == N.id`。单边不一致由校验器报 `E_SUPERSESSION_TARGET_INVALID` / `E_MISSING_SUPERSEDED_BY` 警告。

### 6.2 写入规则（`mind_propose_decision`）

1. 目标 Vault 必须与所有被取代决策所在 Vault 相同；跨 Vault → `E_CROSS_VAULT_SUPERSEDE`（提示调用方显式指定正确 `vault`，或先路由到同库）。
2. 每个被取代 ID 必须：存在、`type: decision`、`status: active`、当前 `superseded_by` 为空。
   - 不存在 → `E_NOT_FOUND`
   - 已 `superseded` 或 `archived` → `E_SUPERSEDED_ALREADY`
3. 调用方 MUST 为每个被取代 ID 提供 `supersedes_expected_etags`；ETag 不符 → `E_ETAG_MISMATCH`，整笔操作不落盘。
4. 链环检测：现有 `superseded_by` 图必须无环且链长 ≤ 64；否则 `E_SUPERSESSION_CYCLE`。
5. 原子性：新建 ADR + 标记全部旧 ADR 在**同一 Git 提交**内完成（崩溃恢复见 §3.7）。
6. 编号分配：`N = max(现有 ADR 编号) + 1`，4 位零填充；在 Vault 写锁 + pull/rebase 之后分配；若推送因编号撞车被拒，重试时重新分配（最多 3 次），仍失败则走冲突隔离。

### 6.3 读取与过滤规则

- 解析有效链：从任一文档沿 `superseded_by` 走到终点；终点应为 `active`；若终点为 `archived` 或缺失，则该链无生效决策，返回 `meta.warnings: ["W_DANGLING_SUPERSESSION"]`。
- `mind_align` / `mind_resume` / `mind_search` 默认只取 `status: active` 的决策；`superseded` 默认排除（`include_superseded: true` 时以 `superseded: true` 标记返回，且不进入上下文包 P1 有效决策区）。
- `mind_read` 始终允许读取 `superseded` 文档，但返回 `superseded: {superseded_by, superseded_at}`，并在 `meta.warnings` 附 `W_SUPERSEDED`，提示调用方改读新决策。
- 跨 Vault：按联邦优先级选出同 `id` 的胜出副本后，再以胜出副本的 `status` 与 `superseded_by` 构建取代图（见 `FEDERATION_AND_SYNC.md` §6）。

### 6.4 适用边界

- `decision` 是主要对象；`goal` 与 `knowledge` 允许同样机制（如目标被新目标卡取代、知识卡被新结论取代）。
- `handoff`、`session` 禁止 `superseded`：handoff 通过就地更新表达最新态；session 是历史记录，只可 `archived`。

---

## 7. `sessions/` 分片与主仓轻量化红线

### 7.1 命名规则

```text
sessions/<YYYY-MM>/<ts>-<user>-<model>-<shortid>.md
例：sessions/2026-12/20261221-1720-dick-claude-opus-4-6-a3f1.md
```

- `<ts>`：UTC `YYYYMMDD-HHMM`（分钟精度）；同一分钟可有多条，由 `<shortid>` 区分。
- `<user>`：user slug；`<model>`：model slug；`<shortid>`：4 位小写十六进制随机（由 `mind_log_session` 生成，碰撞则重试）。
- 一条会话 = 一个文件；**永不覆盖已有文件**；不追加到他人文件。
- 这保证多人/多模型并发写会话时在 Git 层面天然无冲突（只新增路径）。

### 7.2 轻量化红线（主仓）

| 约束 | 阈值 | 违反时 |
| --- | --- | --- |
| 单个会话文件总字节 | ≤ 32768 B（32 KiB） | `E_SESSION_TOO_LARGE`（写入前 fail-closed） |
| 单个会话文件正文 | ≤ 24576 B（24 KiB） | `E_SESSION_TOO_LARGE` |
| `summary` | ≤ 500 字符 | `E_INVALID_ARGUMENT` |
| 列表项数量 | 每类 ≤ 50 / `next_actions` ≤ 20 | `E_INVALID_ARGUMENT` |
| 单条列表文本 | ≤ 500 字符（`next_actions` ≤ 300） | `E_INVALID_ARGUMENT` |
| 原始全量对话 | **禁止入主仓** | 命中大段对话/超限 → `E_SESSION_TOO_LARGE`；只允许 `transcript_ref` 指针 |

- 主仓（Git）只存结构化纪要、决策、目标、续跑快照与知识卡；原始 Transcript 默认存本地（`store: local`）或后续 S3/R2 冷存（M3），主仓仅留 `transcript_ref`（URI + sha256 + bytes）。
- 建议阈值：会话文件 ≥ 16 KiB 时 `mind_log_session` 返回 `W_SESSION_LARGE` 警告，提示精简。
- 附件（截图、二进制）不入 `sessions/`；放 `assets/` 或 `knowledge/assets/`，会话纪要只引用路径。

### 7.3 只增不改与归档

- 会话纪要创建后，除 `status: active → archived`（以及人类补充正文）外不修改。
- `onemind consolidate`（M2）扫描时间窗内的 `sessions/`，生成 `knowledge/` **草案**（`status: draft`）供人类在 Obsidian 审阅转正；不覆盖人工策展笔记。

---

## 8. 完整示例（Session）

```markdown
---
schema_version: 1
id: sess-20261221-1720-dick-claude-opus-4-6-a3f1
type: session
title: M0 规范起草会话
status: active
project: one-mind
created_at: 2026-12-21T17:20:05Z
updated_at: 2026-12-21T17:20:05Z
revision: 1
author: dick
author_model: claude-opus-4-6
tags: [one-mind, m0]
ts: 2026-12-21T17:20:00Z
user: dick
model: claude-opus-4-6
client: claude-code
summary: 定稿 Vault 目录布局与时间覆盖规则，确认 ADR 跨库禁止取代。
key_decisions:
  - 主仓只存结构化纪要，原始对话走 transcript_ref 冷存
  - 时间覆盖仅允许同一 Vault 内原子完成
artifacts:
  - label: M0 规范 PR
    ref: https://github.com/jonsams968-cloud/one-mind/pull/1
    kind: pr
open_questions:
  - 许可证最终选 MIT/Apache-2.0 还是 MITNC-1.0
next_actions:
  - 人类确认许可证后初始化 one-mind 仓库
transcript_ref:
  store: local
  uri: file:///home/dick/.onemind/transcripts/2026/12/20261221-1720-a3f1.jsonl.gz
  sha256: 3b1f0c2d9e4a5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcd
  bytes: 184320
---

## Summary
定稿 Vault 目录布局与时间覆盖规则，确认 ADR 跨库禁止取代。

## Key Decisions
- 主仓只存结构化纪要，原始对话走 transcript_ref 冷存
- 时间覆盖仅允许同一 Vault 内原子完成

## Artifacts
- M0 规范 PR：https://github.com/jonsams968-cloud/one-mind/pull/1

## Open Questions
- 许可证最终选 MIT/Apache-2.0 还是 MITNC-1.0

## Next Actions
- 人类确认许可证后初始化 one-mind 仓库
```

---

## 9. 变更记录

| 版本 | 日期 | 变更 |
| --- | --- | --- |
| 1.0.0-draft | 2026-12-21 | 首版 M0 冻结候选：目录布局、通用信封、4+2 Schema、时间覆盖、session 分片与轻量化红线、校验码 |
