# One-Mind 联邦治理与可插拔同步规范（FEDERATION_AND_SYNC）

- 文档版本：`1.0.0-draft`（M0 冻结候选）
- 状态：待人类审阅定稿；定稿后原样落入 `one-mind/spec/FEDERATION_AND_SYNC.md`
- 关联文档：`VAULT_SPEC.md`（文件/字段契约）、`MCP_CONTRACT.md`（工具契约）
- 规范用语：**MUST / MUST NOT / SHOULD / MAY** 按 RFC 2119 解释。

---

## 1. 概念与边界

**联邦（Federation）**：One-Mind 同时挂载多个独立 Vault（各自是独立 Git 仓、独立成员与权限），对模型暴露**一个统一的 `onemind mcp` 入口**与统一检索视图。不把个人、团队、项目塞进同一仓库。

**治理（Governance）**：多库拼在一起后的四条硬规矩——

1. **写入路由**：哪类文档写到哪个 Vault；
2. **读写 Scope**：谁能读/写哪些目录（`private/` 对模型默认不可见）；
3. **冲突裁决**：多库出现同一 `id` 时听谁的（默认 `project > team > personal`）；
4. **时间覆盖**：新决策作废旧决策（见 `VAULT_SPEC.md` §6）。

**边界**：One-Mind 不做跨设备远程唤醒与 RPC 调度（留给 `A2A-Link`）；不硬编码任何 Git 托管厂商 API（GitHub / Forgejo / Gitea / GitLab / SSH 裸仓一律通过标准 Git 协议访问）。

---

## 2. 配置文件 `onemind.toml`

### 2.1 配置解析优先级

按以下顺序取**第一个存在**的文件：

1. `--config <path>` 命令行参数；
2. 环境变量 `ONEMIND_CONFIG`；
3. 当前工作目录 `./onemind.toml`；
4. `${XDG_CONFIG_HOME:-~/.config}/onemind/onemind.toml`。

`onemind.toml` **不放在 Vault 内**（它引用多个 Vault 路径）。解析器 MUST 拒绝未知键（防拼写错误静默生效），未知键 → `E_CONFIG_INVALID`。`version` MUST 为 `1`。

### 2.2 完整字段定义

```toml
version = 1

[general]
actor = "dick"                  # 默认 user slug；可被 --actor / ONEMIND_ACTOR 覆盖
default_max_tokens = 4000       # mind_resume 默认预算
max_tokens_cap = 64000          # 允许的最大预算上限
index_watch = true              # 是否启用文件监听增量索引
auto_reindex = true             # 启动时若索引缺失/过期自动重建
lock_timeout_ms = 3000          # 本地写锁等待上限

[sync]
default_backend = "git"         # 对应 SyncBackend::name()
pull_before_write = true        # 每次写操作前 fetch+rebase
push_after_commit = true        # 提交后尝试推送；失败不阻塞本地成功
rebase_retries = 3              # 推送被拒后的 fetch+rebase 重试次数
conflict_branch_prefix = "conflict/"
proposal_branch_prefix = "proposal/"
# 冲突隔离时是否尽力推送 conflict 分支（离线时保留本地分支）
push_conflict_branch = true

[[vaults]]
name = "personal"               # 必填，^[a-z0-9][a-z0-9-]{0,31}$，全配置唯一
kind = "personal"               # 必填：personal | team | project
path = "~/Vaults/personal"      # 必填；支持 ~ 展开；必须为绝对路径解析后
remote = "git@github.com:org/personal-vault.git"  # 可选；省略或 backend="none" 表示仅本地
branch = "main"                 # 可选，默认 "main"
backend = "git"                 # 可选，默认取 [sync].default_backend；"none" 表示本地-only
enabled = true                  # 可选，默认 true
priority = 100                  # 可选；缺省 personal=100, team=200, project=300；数值越大越优先
projects = ["*"]                # 可选，默认 ["*"]；该项目可路由/归属到此 Vault
read = ["**"]                   # 可选，默认 ["**"]；允许模型读取的 glob
write = [                       # 可选，默认 []（显式开放才可写）
  "goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**",
]
deny = ["private/**"]           # 可选；在默认 deny 之上追加；private/** 永远对模型 deny
proposal_required = []          # 可选，默认 []；命中路径走提案分支（M2 启用，推荐 ["goals/**","decisions/**"]）

[[vaults]]
name = "team-core"
kind = "team"
path = "~/Vaults/team-core"
remote = "git@github.com:org/team-vault.git"
branch = "main"
backend = "git"
projects = ["one-mind", "a2a-link"]
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]
proposal_required = []          # M2 建议改为 ["goals/**", "decisions/**"]

[[vaults]]
name = "proj-one-mind"
kind = "project"
path = "~/Vaults/projects/one-mind"
remote = "git@github.com:org/proj-one-mind-vault.git"
branch = "main"
backend = "git"
projects = ["one-mind"]
read = ["**"]
write = ["goals/**", "decisions/**", "handoffs/**", "sessions/**", "knowledge/**"]
deny = ["private/**"]
proposal_required = []

[routing]
# 规则按声明顺序匹配，第一条满足全部已声明条件的规则生效
[[routing.rules]]
match_type = ["session", "handoff"]
project = "one-mind"
vault = "proj-one-mind"

[[routing.rules]]
match_type = ["goal", "decision", "knowledge"]
project = "one-mind"
vault = "team-core"

[[routing.rules]]
match_type = ["goal", "decision", "handoff", "session", "knowledge"]
vault = "personal"
```

字段校验规则：

- `vaults` 至少 1 项；`name` 唯一；`path` 解析后不得重复（同一路径不能挂两次）；`path` 必须存在且含 `.onemind/` 或为 `onemind init` 创建的空目录。
- `kind = "project"` 的 Vault MUST 指定非 `["*"]` 的 `projects` 列表（否则 `E_CONFIG_INVALID`）。
- `backend` 必须已注册；`"git"` 与 `"none"` 内建。未知 backend → `E_CONFIG_INVALID`。
- `priority` 显式值覆盖 kind 默认值；同优先级按 `vaults` 数组顺序靠前者优先，再按 `name` 字典序。
- `read` / `write` / `deny` / `proposal_required` 均为 Vault 相对 POSIX 路径 glob（见 §4.1）；`write` 中的路径若不在 `read` 中仍可写（写后需可读回，推荐同时包含）。
- `deny` 无法解除 `private/**` 对模型工具的默认拒绝（硬红线，见 §4.2）。
- 未知键（任意层级）→ `E_CONFIG_INVALID`；`version != 1` → `E_CONFIG_UNSUPPORTED_VERSION`。

---

## 3. 写入路由

### 3.1 输入

一次写请求携带：`op`（`checkpoint` / `log_session` / `propose_decision`）、`project`、文档 `type`（`handoff` / `session` / `decision`）、可选显式 `vault`、目标路径前缀（由类型决定：`handoffs/`、`sessions/`、`decisions/`）。

### 3.2 路由算法（确定性，fail-closed）

1. **显式 `vault`**：若调用方指定了 `vault`：
   - 未挂载 / `enabled = false` → `E_VAULT_NOT_FOUND`；
   - 后续 Scope 校验失败 → `E_SCOPE_DENIED` / `E_PROPOSAL_UNSUPPORTED`（**不回退**到其他 Vault，避免静默写错库）。
2. **规则匹配**：按 `[routing].rules` 顺序，第一条满足以下全部条件的规则：
   - 若声明 `match_type`：`type ∈ match_type`；
   - 若声明 `project`：`project == rule.project`（规则可写 `"*"` 匹配任意项目）；
   - 若声明 `path_prefix`：目标路径以该前缀开头（可选字段，保留）；
   - 规则命中的 `vault` 必须存在且 `enabled`；若该 Vault 的 `projects` 不包含该项目 → `E_ROUTE_AMBIGUOUS`（配置错误，fail-closed）。
   - 规则命中后只取该 Vault，不做回退；Scope 失败直接返回错误。
3. **默认路由**（无规则命中）：
   - `session` / `handoff`：`kind = project` 且 `projects` 匹配该项目的 Vault（唯一）→ `kind = team` 且匹配的 Vault（唯一）→ `kind = personal` 的 Vault（唯一）；
   - `decision` / `goal` / `knowledge`：`kind = team` 且匹配（唯一）→ `kind = project` 且匹配（唯一）→ `kind = personal`（唯一）；
   - `secret`：不做自动路由；仅当唯一 Vault 已存在 `secrets/<name>.enc.yaml` 或调用方显式指定 `vault` 时确定；否则 `E_ROUTE_AMBIGUOUS`。
   - 同一档存在多个候选（例如两个 team Vault 都 `projects = ["*"]`）→ `E_ROUTE_AMBIGUOUS`，提示在 `onemind.toml` 中增加显式 `[[routing.rules]]`。
4. **`private/**`**：任何写入只允许落到 `personal` Vault（人类/CLI 专用）；模型工具永远 `E_PRIVATE_DENIED`。
5. **写入目标路径**由类型与 `project` 决定（`VAULT_SPEC.md` §2/§4），调用方不能通过参数改写路径（防越界）。`mind_propose_decision` 的 `supersedes` 目标必须与目标 Vault 相同，否则 `E_CROSS_VAULT_SUPERSEDE`。

### 3.3 读路由（`mind_read` / `mind_align` / `mind_resume`）

- 指定 `vault` → 只读该 Vault（不可读/不存在 → 对应错误）。
- 指定 `id` → 在所有可读 Vault 中查找；多个命中按 §6 优先级裁决，其余列入 `meta.shadowed`。
- 指定 `path` → 若省略 `vault` 且多个 Vault 命中不同 `id` → `E_AMBIGUOUS_PATH`；同 `id` 则按优先级裁决。
- `mind_search` 默认跨全部可读 Vault 联合检索，结果按 §6 去重。

---

## 4. Scope 与权限

### 4.1 Glob 语义

- 匹配对象：Vault 相对 POSIX 路径（如 `sessions/2026-12/20261221-1720-dick-claude-opus-4-6-a3f1.md`），区分大小写。
- `*` 匹配单个路径段内任意字符（不跨 `/`）；`?` 匹配单字符；`**` 匹配零或多段；`**/` 前缀可匹配任意深度；`prefix/**` 匹配 `prefix/` 下全部。
- 实现 SHOULD 使用成熟 globset 语义并在契约测试中固定用例；不得依赖 `fnmatch` 的可选扩展。

### 4.2 评估顺序（`mind-core::scope::check`）

对每次模型工具的读/写请求，按顺序执行：

1. **路径规范化**：拒绝绝对路径、`..`、NUL、空段；解析后必须仍位于 Vault 根内；拒绝经由符号链接逃逸（`realpath` 校验）；非法 → `E_SCOPE_DENIED`。
2. **硬拒绝**：
   - 路径匹配 `private/**` → `E_PRIVATE_DENIED`（无论 `read`/`write`/`deny` 如何配置，对模型工具**永远拒绝**）；
   - 内容类工具（`mind_read`/`mind_search`/`mind_align`/`mind_resume`/`mind_checkpoint`/`mind_log_session`/`mind_propose_decision`）命中 `secrets/**` 或 `*.enc.yaml` → `E_SECRET_EXPOSURE_BLOCKED`；
   - 写入内容命中明文密钥模式 → `E_PLAINTEXT_SECRET`（见 `MCP_CONTRACT.md` §6.2）。
3. **配置 `deny`**：命中 → `E_SCOPE_DENIED`（`private/**` 已在前一步处理）。
4. **允许列表**：
   - 读：必须匹配 `read`，否则 `E_SCOPE_DENIED`；
   - 写：必须匹配 `write`，否则 `E_SCOPE_DENIED`。
5. **提案保护**：写路径匹配 `proposal_required` 时：
   - 后端 `capabilities().proposal_branches == true` → 走提案分支流程（§8.4），不直接写受保护分支；
   - 否则 → `E_PROPOSAL_UNSUPPORTED`（fail-closed，不降级为直接写入）。
6. 通过。

补充规则：

- `mind_secret_list` 是唯一例外：由 `mind-secret` 直接读取 `secrets/*.enc.yaml` 的顶层元数据与 `data` 键名，**不经过**内容工具路径，也**绝不读取值**；仍受 Vault `read`/`deny` 与 `enabled` 约束。
- Scope 校验 MUST 在 `mind-core` 中完成后再交给 IO 层；`mind-index` / `mind-sync` 内部不得绕过 Scope 读取文件；`mind-cli` 做一次防御性复核。
- 索引器在构建 FTS 索引时 MUST 跳过 `private/**` 与 `secrets/**`，确保 `mind_search` 不可能泄露其片段或标题。

---

## 5. 多库冲突优先级裁决

### 5.1 优先级

- `priority(vault)`：配置显式 `priority` > kind 默认值（`project = 300`、`team = 200`、`personal = 100`）。
- 数值大者胜出；相同则 `vaults` 数组声明靠前者胜出；再相同（不可能，`name` 唯一）按 `name` 字典序。
- 结论：默认 **`project > team > personal`**。

### 5.2 同一 `id` 多库出现

- `mind_read(id)` / `mind_search` / `mind_align` / `mind_resume` 以胜出副本为唯一有效副本。
- 落选副本 MUST 在 `meta.shadowed` 中列出：`[{vault, path, etag, updated_at}]`，供审计与排查；`mind_search` 的 `total_estimate` 按去重后计数。
- `mind_read(path)` 路径冲突按 §3.3 处理（不同 `id` → `E_AMBIGUOUS_PATH`；同 `id` → 优先级裁决）。

### 5.3 时间覆盖与跨库

- 先按 §5.1 对每个 `id` 选出胜出副本，再以胜出副本的 `status` / `superseded_by` / `supersedes` 构建取代图（`VAULT_SPEC.md` §6）。
- 写时禁止跨 Vault 取代（`E_CROSS_VAULT_SUPERSEDE`）；读取时若 `superseded_by` 指向的 ID 在可读 Vault 中不存在 → `W_DANGLING_SUPERSESSION`，该决策仍视为 superseded（不进入有效上下文）。
- 优先级高于「更新时间」：即使低优先级 Vault 的副本更新，也不覆盖高优先级 Vault 的同 `id` 副本；如确需更新，应路由到高优先级 Vault 写入，或显式指定 `vault`。

### 5.4 内容冲突（同 ID 不同内容）的可见性

- 当胜出副本与落选副本 `etag` 不同，`mind_read` 的 `meta.warnings` 追加 `W_SHADOWED_DIVERGED`，并在 `meta.shadowed` 列出；不自动合并、不自动删除落选副本。

---

## 6. `SyncBackend` Trait 抽象（Rust）

放在 `mind-sync` crate。核心只依赖 Trait 与数据结构，不依赖具体后端。

```rust
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct VaultId(pub String);

#[derive(Clone, Debug)]
pub struct Actor {
    pub user: String,   // user slug
    pub model: String,  // model slug
}

#[derive(Clone, Debug)]
pub struct RepoCtx {
    pub vault: VaultId,
    pub path: PathBuf,          // 本地 Vault 根目录
    pub remote: Option<String>, // 任意 Git URL：https/ssh/file
    pub branch: String,
    pub actor: Actor,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SyncCapabilities {
    pub rebase: bool,             // 支持 pull --rebase 线性历史
    pub proposal_branches: bool,  // 支持提案分支
    pub conflict_isolation: bool, // 支持 conflict/<actor>-<ts> 隔离
    pub archive: bool,            // 预留：是否同时实现 ArchiveBackend
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SyncState {
    Clean,        // 与远端一致
    Ahead(u32),   // 本地领先
    Behind(u32),  // 本地落后
    Diverged,     // 分叉
    Dirty,        // 有未提交改动
    Offline,      // 远端不可达
}

#[derive(Clone, Debug)]
pub struct SyncStatus {
    pub state: SyncState,
    pub head: Option<String>,
    pub remote_head: Option<String>,
    pub pending_files: Vec<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct CommitRequest {
    pub paths: Vec<PathBuf>,   // Vault 相对路径；仅提交这些路径
    pub message: String,       // 首行摘要 + 可选正文（trailer 由后端追加）
    pub op_id: String,         // 幂等操作 ID
    pub actor: Actor,
}

#[derive(Clone, Debug)]
pub struct CommitReport {
    pub commit: String,
    pub paths: Vec<PathBuf>,
}

#[derive(Clone, Debug, Default)]
pub struct PullReport {
    pub fast_forwarded: bool,
    pub rebased: bool,
    pub commits_applied: u32,
}

#[derive(Clone, Debug)]
pub struct PushReport {
    pub pushed: bool,
    pub rejected_reason: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct SyncReport {
    pub pull: Option<PullReport>,
    pub push: Option<PushReport>,
    pub pending: bool, // true = 本地已成功但尚未推送到远端
}

#[derive(Clone, Debug)]
pub struct ConflictInfo {
    pub remote: String,
    pub branch: String,
    pub paths: Vec<PathBuf>,
    pub remote_head: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ConflictBranch {
    pub name: String,   // conflict/<actor>-<ts>
    pub commit: String,
    pub pushed: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("git runtime unavailable: {0}")]
    RuntimeUnavailable(String),
    #[error("not a git repository: {0}")]
    NotARepo(PathBuf),
    #[error("remote unavailable: {0}")]
    RemoteUnavailable(String),
    #[error("authentication failed: {0}")]
    AuthFailed(String),
    #[error("rebase conflict: {0:?}")]
    Conflict(ConflictInfo),
    #[error("push rejected: {0}")]
    PushRejected(String),
    #[error("unsupported operation: {0}")]
    Unsupported(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub trait SyncBackend: Send + Sync {
    /// 后端标识，对应 onemind.toml 中 vault.backend
    fn name(&self) -> &'static str;

    /// 能力声明；核心据此决定是否允许提案流/冲突隔离
    fn capabilities(&self) -> SyncCapabilities;

    fn status(&self, ctx: &RepoCtx) -> Result<SyncStatus, SyncError>;

    /// 拉取并对齐本地分支（默认 rebase，不产生 merge commit）
    fn pull(&self, ctx: &RepoCtx) -> Result<PullReport, SyncError>;

    /// 仅提交给定路径；不得隐式提交其他文件
    fn commit(&self, ctx: &RepoCtx, req: &CommitRequest) -> Result<CommitReport, SyncError>;

    /// 推送到远端；绝不 force push 共享分支
    fn push(&self, ctx: &RepoCtx) -> Result<PushReport, SyncError>;

    /// 冲突隔离：把本地未合入提交保存到 conflict/<actor>-<ts>，
    /// 并将工作分支复位到远端分支；返回隔离分支信息
    fn isolate_conflict(
        &self,
        ctx: &RepoCtx,
        info: &ConflictInfo,
    ) -> Result<ConflictBranch, SyncError>;

    /// 便捷组合：pull → push；默认实现可直接调用上面两个方法
    fn sync(&self, ctx: &RepoCtx) -> Result<SyncReport, SyncError> {
        let pull = self.pull(ctx)?;
        let push = self.push(ctx)?;
        let pending = !push.pushed;
        Ok(SyncReport { pull: Some(pull), push: Some(push), pending })
    }

    /// 在隔离分支上提交提案（proposal_required 路径），返回分支名与提交
    fn commit_proposal(
        &self,
        ctx: &RepoCtx,
        req: &CommitRequest,
        branch: &str,
    ) -> Result<ConflictBranch, SyncError> {
        let _ = (ctx, req, branch);
        Err(SyncError::Unsupported("proposal_branches".into()))
    }
}
```

设计要点：

- `SyncBackend` 只关心「仓库/提交/分支」；**业务级原子性**（临时文件 + rename + ETag 校验）在 `mind-core` / `mind-cli` 完成。
- 所有路径参数为 Vault 相对路径；后端不得接受绝对路径或越界路径。
- `commit` 必须「只提交 `req.paths`」；后端不得执行 `git add -A`。
- 后端必须可被 mock 用于单测；核心逻辑不得 `#[cfg]` 硬编码某后端。

---

## 7. V1 默认实现：`GitBackend`

### 7.1 运行时与兼容性

- 面向**标准 Git 协议**：HTTPS / SSH / `file://` / 本地裸仓；兼容 GitHub、Forgejo、Gitea、GitLab 与任意 SSH 裸仓。
- **禁止**在核心或 `GitBackend` 中调用任何托管厂商 REST/GraphQL API（不硬编码 GitHub API）；PR 创建由人在托管平台完成（M2 仅产出分支与提示，M3 可选独立 forge 适配器）。
- V1 实现方式：`GitBackend` 通过 `std::process::Command` 调用系统 `git` CLI（要求 `git >= 2.30`），认证完全委托给 git（SSH agent / credential helper / `GIT_ASKPASS`）；One-Mind 自身不存储 Git 凭据。
  - 理由：对 SSH、credential helper、代理、LFS 的兼容性最好，不引入 libgit2/OpenSSL 构建负担。
  - 预留：M3 可增加纯 Rust 后端（`gix`）作为可替换实现，Trait 不变。
- 启动时若 `git` 不存在：`onemind status` 与本地只读工具仍可用（降级为 `Offline`），涉及远端同步的操作返回 `E_SYNC_FAILED`（`RuntimeUnavailable`），不影响本地写入。

### 7.2 `onemind init` 与仓库初始化

`onemind init <vault> --kind <personal|team|project> [--remote <url>] [--branch main]`：

1. 创建目录结构（`VAULT_SPEC.md` §2）与 `.gitignore`；
2. `git init -b <branch>`（若尚无 `.git`）；
3. 若指定 `--remote`：`git remote add origin <url>`；
4. 生成初始提交（空目录占位 + `.gitignore` + `README.md` 模板）；**不**自动 push，除非显式 `--push`。

### 7.3 提交规范（分片提交）

- **一次逻辑写操作 = 一个提交**；绝不跨操作批量提交，绝不 `git add -A`。
- 分片键 =（操作类型，项目）；一个提交只包含同一分片路径：
  - `mind_log_session`：仅新增的单个 session 文件；
  - `mind_checkpoint`：仅 `handoffs/<project>.md`；
  - `mind_propose_decision`：新 ADR 文件 + 被取代的旧 ADR 文件（同一逻辑操作，必须同一提交）。
- 提交消息：

```text
<type>(<project>): <summary ≤ 72 chars>

Onemind-Actor: <user>/<model>
Onemind-Op: <op-id>
Onemind-Contract: 1
```

  其中 `<type>` ∈ `session | handoff | decision | proposal`。
- Git 身份：使用仓库本地 `user.name` / `user.email`（由 `onemind init` 配置或用户自设）；不得修改全局 git 配置。
- 不创建 merge commit：拉取一律 rebase，保持线性历史。

### 7.4 写操作完整时序（`pull_before_write = true`）

```text
1. 本地写锁（.onemind/locks/vault.lock，超时 lock_timeout_ms）
2. fetch origin <branch>（离线/失败 → 记 W_OFFLINE，继续本地流程）
3. 若远端领先：
   a. 先提交本地未提交改动（若有）到临时分支/提交（避免 autostash 丢失）
   b. git rebase origin/<branch>
   c. 冲突 → git rebase --abort → isolate_conflict → 工作分支复位到 origin/<branch>
      → 返回 E_SYNC_CONFLICT（含 conflict_branch、paths）；调用方重试写操作
4. 重新读取目标文件，按 ETag 做乐观锁校验（失败 → E_ETAG_MISMATCH）
5. 临时文件 + fsync + rename（多文件按 VAULT_SPEC §3.7 顺序）
6. commit(req.paths)
7. push（push_after_commit=true 时；绝不 force）
   - 被拒（非快进）→ 回到 3 重试，最多 rebase_retries 次
   - 仍失败 → 保留本地提交，返回 pending_sync=true + W_SYNC_PENDING
   - 离线/认证失败 → 同上（本地成功，pending_sync=true）
8. 释放写锁
```

关键语义：

- **离线优先**：第 2/7 步的远端失败不导致写入失败；写入在本地提交成功即返回成功，`pending_sync: true`，下次 `onemind sync` 或下次写操作时重试。
- **冲突隔离**（`isolate_conflict`）：
  1. `git rebase --abort`，确认工作区无冲突标记；
  2. 以本地未合入提交为头创建分支 `conflict/<actor>-<ts>`（`<ts>` = UTC `YYYYMMDD-HHMM`，重名追加 `-2`）；
  3. `push_conflict_branch = true` 时尝试 `git push origin conflict/<actor>-<ts>`（新 ref，非 force）；推送失败则保留本地分支并在结果中 `pushed: false`；
  4. 仅当冲突分支已存在本地 ref（无论是否推送成功）才将当前分支 `git reset --hard origin/<branch>`；若 `origin/<branch>` 不存在则不复位；
  5. 返回 `E_SYNC_CONFLICT`，携带 `conflict_branch`、`paths`、`remote`、`commit`；
  6. 绝不把冲突标记留在工作区，绝不丢失本地提交。
- **禁止 force push**：共享分支只接受快进推送；仅 `conflict/*` 与 `proposal/*` 为新建 ref 推送。
- **空远端**（首次推送）：`git push -u origin <branch>`。

### 7.5 提案分支（M2 启用）

命中 `proposal_required` 的写操作（`goals/**`、`decisions/**` 等）：

1. 完成 pull/rebase 后，从当前 HEAD 创建 `proposal/<actor>-<ts>`；
2. 在该分支上写入并提交（不改动 `<branch>`）；
3. 推送 `proposal/<actor>-<ts>`（新 ref，非 force）；
4. 返回 `proposal_branch` 与 `merged: false`；PR 由人在托管平台创建/评审/合并（One-Mind 不调用任何 forge API）；
5. 若后端 `capabilities().proposal_branches == false` → `E_PROPOSAL_UNSUPPORTED`。

M1 默认 `proposal_required = []`；M2 推荐在团队/项目 Vault 上启用 `["goals/**", "decisions/**"]`，并配合仓库 `CODEOWNERS`。

### 7.6 能力声明

```rust
SyncCapabilities {
    rebase: true,
    proposal_branches: true,
    conflict_isolation: true,
    archive: false,
}
```

---

## 8. 扩展点：冷归档与移动端同步

### 8.1 `ArchiveBackend`（S3/R2 冷归档，M3 已落地）

用于原始全量对话、附件等大对象的冷存，与 Git 真相层解耦：

```rust
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveRef {
    pub store: String,   // "s3" | "r2" | "local"
    pub uri: String,     // 例如 s3://bucket/key、r2://bucket/key、file:///...
    pub sha256: String,
    pub bytes: u64,
}

#[derive(Clone, Debug)]
pub struct ArchiveMeta {
    pub content_type: String,
    pub project: Option<String>,
    pub session_id: Option<String>,
}

pub trait ArchiveBackend: Send + Sync {
    fn name(&self) -> &'static str;
    fn put(&self, key: &str, bytes: &[u8], meta: &ArchiveMeta) -> Result<ArchiveRef, ArchiveError>;
    fn get(&self, r: &ArchiveRef) -> Result<Vec<u8>, ArchiveError>;
    fn exists(&self, r: &ArchiveRef) -> Result<bool, ArchiveError>;
    fn list(&self, prefix: Option<&str>) -> Result<Vec<ArchiveObjectInfo>, ArchiveError>;
    fn verify(&self, r: &ArchiveRef) -> Result<ArchiveVerifyReport, ArchiveError>;
}
```

- `mind_log_session` / `onemind archive put --vault <v> --session-path <rel>` 的 `transcript_ref` 只存指针（`store`/`uri`/`sha256`/`bytes`）；归档内容永不同步进 Git。
- `get` 与 `verify` 强制校验 SHA-256 与字节长度，发现篡改或损坏时 fail-closed 返回 `ArchiveError::IntegrityMismatch`。
- 冷归档远端不可达时遵循离线优先不损坏主 Git 仓，支持 `--fallback-local` 暂存本地冷存目录。
- S3 兼容存储（AWS S3 / Cloudflare R2 / MinIO）共用同一纯 Rust AWS Signature V4 (`AWS4-HMAC-SHA256`) HTTP `PUT`/`GET`/`HEAD`/`ListObjectsV2` 实现；凭据严禁明文写入 `onemind.toml` 或 Git Vault，仅允许通过环境变量名 (`access_key_env` / `secret_key_env`) 或 One-Mind Secret Broker 句柄 (`secret_handle`) 注入。

### 8.3 M3 扩展配置段与 `mind-a2a` 生态联动边界

`onemind.toml` 在完全向后兼容 M1/M2 的前提下新增三个可选配置段（均支持 `#[serde(default)]` 与 `#[serde(deny_unknown_fields)]`）：

- `[embedding]`：`provider` (`"local" | "disabled" | "external"`)、`dimensions` (`32..=2048`，默认 `256`)、`model`、`endpoint`、`rrf_k`（默认 `60`）。
- `[archive]`：`default_store` (`"local" | "s3" | "r2"`)、`local_dir`、`endpoint`、`region`、`bucket`、`prefix`、`path_style`、`access_key_env`、`secret_key_env`、`session_token_env`、`secret_handle`。
- `[a2a]`：`a2a_node_bin`、`state_dir`、`require_approval_for`（句柄 glob 策略）、`trusted_keys_file`、`[[a2a.trusted_keys]]`、`audit_log_path`。

`mind-a2a` 作为平级适配 Crate 接入 Workspace：仅依赖 `mind-core`，与 `mind-index` / `mind-sync` / `mind-secret` 互不依赖，由唯一组合根 `mind-cli` 编排；保持 One-Mind 完全可独立运行，不强依赖 `a2a-node`。

### 8.2 移动端同步适配器（预留，M3）

- 任何新同步方式（如 Self-hosted LiveSync / CouchDB、Obsidian Sync、WebDAV）实现为 `SyncBackend` 的新 `impl`，在 `onemind.toml` 中通过 `backend = "<name>"` 选择；核心、索引与 MCP 契约不变。
- 移动端只读/轻写适配器必须声明 `capabilities()`；核心按其能力决定是否允许写、提案或冲突隔离。
- `SyncBackend` 注册表：`mind-sync::registry()` 返回内建 `"git"` 与 `"none"`；M3 通过 feature 或插件注册新后端。

---

## 9. Rust Workspace Crate 职责与单向依赖边界

```text
one-mind/
├── Cargo.toml                 # [workspace] members = ["crates/*"]
├── crates/
│   ├── mind-core/             # 纯领域逻辑，零 IO
│   ├── mind-index/            # 本地派生索引（SQLite FTS5 + 双链图谱 + 文件监听）
│   ├── mind-sync/             # SyncBackend + GitBackend + ArchiveBackend（预留）
│   ├── mind-secret/           # SOPS+age 密文区 + SecretBroker（M2；M1 占位）
│   └── mind-cli/              # 唯一二进制 onemind：CLI + stdio MCP Server
├── spec/                      # 三份基线规范（本文件所在目录）
├── tests/contract/            # 契约单测与夹具 Vault
└── .github/workflows/ci.yml
```

| Crate | 职责 | 允许依赖（第三方） | 禁止 |
| --- | --- | --- | --- |
| `mind-core` | 信封/Schema 解析与校验、ID/时间/Wikilink、时间覆盖图、联邦配置模型、路由、Scope 评估、ETag/乐观锁、Token 估算与 `mind_resume` 预算组装、错误码 | `serde`, `serde_yaml`, `serde_json`, `sha2`, `time`（或 `chrono`）, `globset`/`regex`, `thiserror` | 任何文件 IO、SQLite、git、网络、进程、异步运行时、`mind-index`/`mind-sync`/`mind-secret`/`mind-cli` |
| `mind-index` | SQLite FTS5 全文索引、Frontmatter 过滤字段、`[[Wikilinks]]` 邻接图、增量文件监听、删库重建、检索排序与分页游标 | `rusqlite`（bundled FTS5）、`notify`、`serde*`、`thiserror` + `mind-core` | `mind-sync`、`mind-secret`、`mind-cli`；不得绕过 Scope 读取 `private/**`/`secrets/**` |
| `mind-sync` | `SyncBackend` Trait、`GitBackend`、`ArchiveBackend`（预留）、冲突隔离、提案分支、同步状态 | `std::process`（调用 `git`）、`thiserror`、`time` + `mind-core` | `mind-index`、`mind-secret`、`mind-cli`；不得调用托管厂商 API |
| `mind-secret` | SOPS+age 密文读写、`.sops.yaml` 解析、密钥元数据读取、`SecretBroker`（子进程注入，M2）、明文密钥模式守卫 | `age`、`secrecy`/`zeroize`、`serde*`、`thiserror` + `mind-core` | `mind-index`、`mind-sync`、`mind-cli`；不得把明文写入日志/返回值 |
| `mind-cli` | 唯一二进制 `onemind`；CLI 子命令、stdio MCP Server（JSON-RPC/MCP）、配置加载、组件装配、写锁、幂等键存储、错误映射 | 以上 4 个 crate + `tokio`（仅 stdio/信号，可选 `smol`）、`clap`、`tracing`、`tracing-subscriber` | 不得承载业务规则（规则必须在 `mind-core`）；不得被其他 crate 依赖 |

依赖方向（严格单向，允许 `cli → {core, index, sync, secret}`，`{index, sync, secret} → core`；同级互不依赖）：

```mermaid
title="one-mind Crate 依赖图"
flowchart TB
    CLI["mind-cli（二进制 onemind：CLI + MCP stdio）"]
    IDX["mind-index（SQLite FTS5 / 图谱 / watcher）"]
    SYN["mind-sync（SyncBackend / GitBackend / Archive）"]
    SEC["mind-secret（SOPS+age / SecretBroker）"]
    CORE["mind-core（纯领域：Schema / 路由 / Scope / 时间覆盖 / 预算 / ETag）"]

    CLI --> IDX
    CLI --> SYN
    CLI --> SEC
    CLI --> CORE
    IDX --> CORE
    SYN --> CORE
    SEC --> CORE
```

边界守则：

1. `mind-core` 是叶子节点，**零 IO**；所有文件、时钟（通过注入 `Clock` 或在 cli 层取时间）、进程、网络都在外层。
2. `mind-index` / `mind-sync` / `mind-secret` 是平级适配器，**互不依赖**；它们之间需要协作时由 `mind-cli` 编排（例如 `mind_log_session` 先由 core 校验、再由 sync 提交、再由 index 增量更新）。
3. `mind-cli` 是唯一组合根（composition root）；其他 crate 不得依赖 `mind-cli`，不得有 `main.rs`。
4. 依赖边界用 CI 断言：`cargo deny check bans` 或脚本检查 `cargo tree -p mind-core` 不得出现 IO/SQLite/git/网络 crate；`mind-index` 的依赖树不得出现 `mind-sync`/`mind-secret` 等。
5. 错误类型分层：各 crate 暴露 `thiserror` 枚举；`mind-cli` 统一映射为 `MCP_CONTRACT.md` §2.3 的错误码，业务错误码在 `mind-core` 定义。

---

## 10. 「轻快」硬指标与工程约束

| 指标 | 目标 | 约束/测量方式 |
| --- | --- | --- |
| 分发形态 | 单二进制 `onemind` | 不要求 Node/Python/Docker/外部数据库；SQLite 编译内嵌（bundled FTS5）；运行时唯一外部前置为 `git`（仅同步时） |
| 冷启动 | `< 50 ms` | `onemind --version` 与 `onemind mcp` 完成 `initialize` 的 p95（release 构建，本机实测；CI 基准记录） |
| 万级检索 | `< 20 ms` | 10,000 篇模拟文档（含 20% 中文），FTS5 + Frontmatter 过滤 + 1-hop 图谱 p95；基准测试固化在 `tests/bench` |
| 索引重建 | 10,000 篇 `< 10 s` | 删 `.onemind/index.db` 后全量重建耗时（CI 基准） |
| 写入原子性 | 100% | 所有落盘走临时文件 + `fsync` + `rename`；崩溃注入测试（journal 恢复） |
| 离线可用 | 100% | 断网时 `mind_search`/`mind_read`/`mind_checkpoint`/`mind_log_session`/`mind_propose_decision` 本地成功，`pending_sync: true` |
| 二进制体积（参考） | release strip 后 `< 25 MiB` | 非阻塞目标；如超出需在 M1 报告 |
| 常驻内存 | 空闲 `< 30 MiB` RSS | 参考目标；SQLite 懒打开、不缓存全文 |

实现约束：

- 离线优先：任何远端操作失败不得阻断本地读写；同步失败以 `warnings` + `pending_sync` 表达，由 `onemind sync` 重试。
- 索引是纯派生：`.onemind/` 可整体删除；重建不修改任何 Markdown。
- 文件监听（`notify`）仅用于增量更新索引；不得用于触发写入或修改人类文件。
- 单进程内并发：写操作通过 `.onemind/locks/vault.lock`（文件锁）串行化；读操作使用 SQLite WAL 只读快照。
- 日志：默认写 stderr（`tracing`），禁止打印任何密钥值或完整会话正文；敏感字段脱敏。

---

## 11. 错误码（配置 / 路由 / 同步 / 索引）

| 错误码 | 含义 | 可重试 | 典型修复 |
| --- | --- | --- | --- |
| `E_CONFIG_INVALID` | `onemind.toml` 语法/未知键/字段非法 | 否 | 按提示修正配置 |
| `E_CONFIG_UNSUPPORTED_VERSION` | `version != 1` | 否 | 升级 One-Mind 或改配置 |
| `E_VAULT_NOT_FOUND` | 指定 Vault 未挂载/不存在/禁用 | 否 | 检查 `[[vaults]]` 与 `--vault` |
| `E_VAULT_NOT_INITIALIZED` | Vault 目录缺 `.onemind/` 或结构非法 | 否 | 运行 `onemind init` 或检查路径 |
| `E_ROUTE_AMBIGUOUS` | 路由无唯一目标 Vault | 否 | 增加 `[[routing.rules]]` 或显式 `vault` |
| `E_SCOPE_DENIED` | 路径不在 `read`/`write` 允许范围或命中 `deny` | 否 | 调整 Scope 配置或目标路径 |
| `E_PRIVATE_DENIED` | 模型工具访问 `private/**` | 否 | 该内容仅人类可读 |
| `E_SECRET_EXPOSURE_BLOCKED` | 内容工具访问 `secrets/**` | 否 | 使用 `mind_secret_list` 获取句柄元数据 |
| `E_PLAINTEXT_SECRET` | 写入内容命中明文密钥模式 | 否 | 改用 `secrets/*.enc.yaml`（M2） |
| `E_CROSS_VAULT_SUPERSEDE` | 被取代决策不在目标 Vault | 否 | 指定与旧决策相同的 `vault` |
| `E_PROPOSAL_UNSUPPORTED` | 路径要求提案但后端不支持 | 否 | 更换后端或调整 `proposal_required` |
| `E_ETAG_MISMATCH` | 乐观锁失败（文件已被修改/创建/删除） | 否（重读后可重试） | 重新 `mind_read` 后以新 ETag 重试 |
| `E_SUPERSEDED_ALREADY` | 目标决策已被取代或归档 | 否 | 读取最新生效决策 |
| `E_SUPERSESSION_CYCLE` | 取代关系成环或链过长 | 否 | 人工修正 `superseded_by` |
| `E_SESSION_TOO_LARGE` | 会话纪要超过 32 KiB 红线 | 否 | 精简纪要，原始内容走 `transcript_ref` |
| `E_SYNC_CONFLICT` | Git 合并冲突，已隔离到 `conflict/*` | 否（人工处理后） | 检查 `conflict_branch`，合并或丢弃后重试 |
| `E_SYNC_FAILED` | 同步失败（远端不可达/认证/git 不可用） | 是 | 恢复网络/认证后 `onemind sync`；本地写入已保留 |
| `E_INDEX_UNAVAILABLE` | 索引打开/重建失败 | 是 | 删除 `.onemind/index.db` 触发重建 |
| `E_BACKEND_UNSUPPORTED` | 请求的操作后端不支持 | 否 | 检查 `capabilities()` 与配置 |
| `E_INTERNAL` | 未分类内部错误 | 是 | 携带 `details` 上报 |

---

## 12. M1 验收测试清单（同步/联邦部分）

1. **配置解析**：未知键拒绝、`version` 校验、`~` 展开、重复 `name`/`path` 拒绝、`project` kind 必须显式 `projects`。
2. **路由**：显式 `vault` 优先且不回退；规则顺序；默认路由 `session→project→team→personal`；多候选 `E_ROUTE_AMBIGUOUS`；`private/**` 仅 personal。
3. **Scope**：`private/**` 永远 `E_PRIVATE_DENIED`；`secrets/**` 内容工具 `E_SECRET_EXPOSURE_BLOCKED`；`../` 与符号链接逃逸拒绝；`proposal_required` 命中且后端不支持 → `E_PROPOSAL_UNSUPPORTED`。
4. **优先级裁决**：`project > team > personal`；同 kind 显式 `priority`；同 id 去重 + `meta.shadowed`；`W_SHADOWED_DIVERGED`。
5. **Trait 单测**：mock `SyncBackend` 驱动 `mind-cli` 编排；断言 `commit` 只接收本次操作路径、不批量。
6. **GitBackend 集成**（本地裸仓 `file://` 夹具）：
   - 首次推送 `-u`；
   - 并发两写者：后写者 push 被拒 → fetch+rebase 成功（不同文件）；
   - 同文件同 ETag 竞争：先写者成功，后写者 `E_ETAG_MISMATCH`；
   - 人为制造 rebase 冲突 → 自动隔离到 `conflict/<actor>-<ts>`，工作区无冲突标记、无提交丢失、主分支等于远端；
   - 断网（远端路径移除/不可达）写入成功且 `pending_sync: true`，恢复后 `onemind sync` 推送成功；
   - 提交消息 trailer 含 `Onemind-Actor` / `Onemind-Op`。
7. **提案分支**：命中 `proposal_required` 时主分支不变、`proposal/<actor>-<ts>` 存在且包含提交。
8. **Crate 边界**：`cargo tree -p mind-core` 无 IO/DB/git 依赖；`mind-index`/`mind-sync`/`mind-secret` 互不依赖；CI 脚本断言。
9. **性能**：10,000 篇夹具检索 p95 `< 20 ms`、冷启动 p95 `< 50 ms`、重建 `< 10 s`（附基准输出）。
10. **离线优先**：断网下 7 个 MCP 工具（除 `mind_secret_list` 占位）全流程可用。

---

## 13. 未决项与默认值

以下为 M0 阶段已给出默认值、但不阻塞 M1 的项；人类如有不同意见可在审阅时指出：

| 项 | 默认值 | 说明 |
| --- | --- | --- |
| Git 运行时 | 调用系统 `git >= 2.30` | 换取 SSH/credential helper 完整兼容；纯 Rust `gix` 留作 M3 可替换后端 |
| 提案保护默认 | M1 `proposal_required = []` | M2 在团队/项目 Vault 启用 `goals/**`、`decisions/**` |
| 冲突分支推送 | 尽力推送，离线保留本地 | 不因推送失败丢失本地提交 |
| 同步触发时机 | 每次写操作前 pull、提交后 push | 会话/检查点级最终一致，非逐轮实时 |
| 冷归档 | M3 实现 | M1/M2 只保留 `transcript_ref` 指针与 `local` 存储 |
| 移动端适配 | M3 预留 `SyncBackend` 新实现 | 不重造同步协议 |

---

## 14. 变更记录

| 版本 | 日期 | 变更 |
| --- | --- | --- |
| `1.0.0-draft` | 2026-12-21 | 首版 M0 冻结候选：`onemind.toml` 全字段、路由算法、Scope 评估、冲突优先级、`SyncBackend`/`GitBackend`/`ArchiveBackend`、5 Crate 边界、错误码与 M1 验收清单 |
| `1.1.0-m3` | 2026-12-25 | M3 落地：`[embedding]`/`[archive]`/`[a2a]` 可选配置段、纯本地 `Embedder` + RRF 混合检索、`LocalArchiveBackend` 与纯 Rust AWS SigV4 `S3ArchiveBackend`、平级解耦 Crate `mind-a2a` 依赖边界 |
