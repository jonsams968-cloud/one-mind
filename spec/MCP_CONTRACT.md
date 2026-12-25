# One-Mind MCP 契约（MCP_CONTRACT）

- 文档版本：`1.0.0-draft`（M0 冻结候选）
- 状态：待人类审阅定稿；定稿后原样落入 `one-mind/spec/MCP_CONTRACT.md`
- 关联文档：`VAULT_SPEC.md`（文件/字段）、`FEDERATION_AND_SYNC.md`（路由/Scope/同步）
- 规范用语：**MUST / MUST NOT / SHOULD / MAY** 按 RFC 2119 解释。

---

## 1. 传输与协议

- 传输：**MCP over stdio**（`onemind mcp`），JSON-RPC 2.0，每行一条消息（换行分隔），UTF-8。
- MCP 协议版本：`2025-06-18`（`initialize` 时协商；客户端请求旧版本时按 MCP 规范回退或拒绝）。
- 服务端信息：`serverInfo = { name: "onemind", version: "<SemVer>" }`；`capabilities = { tools: { listChanged: false } }`。
- 首批只暴露 `tools`；`resources` / `prompts` / sampling 在 V1 不提供（预留，不阻塞）。
- 工具清单（`tools/list` 顺序固定）：

| # | 工具名 | 类别 | 读/写 | 说明 |
| --- | --- | --- | --- | --- |
| 1 | `mind_align` | 读与续跑 | 只读 | 目标对齐卡：北极星、里程碑、Non-goals、生效决策 |
| 2 | `mind_resume` | 读与续跑 | 只读 | Token 预算内的项目续跑包（目标→决策→handoff→会话） |
| 3 | `mind_search` | 读与续跑 | 只读 | 联邦全文/图谱检索（FTS5 + `[[Wikilinks]]`） |
| 4 | `mind_read` | 读与续跑 | 只读 | 按 `id` 或 `path` 读取单篇文档（含 ETag/revision） |
| 5 | `mind_checkpoint` | 写与沉淀 | 写 | 更新 `handoffs/<project>.md`，ETag 乐观锁，冲突 fail-closed |
| 6 | `mind_log_session` | 写与沉淀 | 写 | 新增分片会话纪要 `sessions/YYYY-MM/<ts>-<user>-<model>-<shortid>.md` |
| 7 | `mind_propose_decision` | 写与沉淀 | 写 | 新建 ADR 并原子取代旧 ADR（时间覆盖） |
| 8 | `mind_secret_list` | 密钥元数据 | 只读 | 仅返回密钥句柄、用途与键名，**永不返回明文** |

- `tools/list` 返回每项包含 `name`、`title`、`description`、`inputSchema`（本文件 §4 的 JSON Schema 原样）、`outputSchema`（成功/失败信封的 JSON Schema，MCP 2025-06-18 支持时提供）、`annotations`（§2.8）。
- 工具调用：`tools/call` 参数 `{ name, arguments }`；服务端**必须**按 `inputSchema` 严格校验（`additionalProperties: false`），未知字段 → `E_INVALID_ARGUMENT`。
- 返回：`result.content = [{ type: "text", text: "<信封 JSON 的 UTF-8 字符串>" }]`；同时提供 `result.structuredContent = <信封对象>`（若客户端/协议支持）。业务失败时 `result.isError = true`，`structuredContent` 仍为失败信封（便于程序判断），**不得**用 JSON-RPC `error` 表达业务错误；仅协议级错误（未知方法、参数不是对象、非法 JSON）用 JSON-RPC `error`（`-32601` / `-32602` / `-32700`）。
- 写工具**不依赖**客户端在对话中传大段上下文；所有内容从 Vault 读取。服务端**无状态**（除本地索引、幂等键与写锁）。
- 不暴露任何 shell/文件系统直通工具；不提供「任意路径读写」。

---

## 2. 通用约定

### 2.1 成功与失败信封

所有工具统一返回以下两种信封之一（`structuredContent` 与 `text` 内容一致）：

成功：

```json
{
  "ok": true,
  "data": { },
  "meta": {
    "contract_version": "1.0.0",
    "vault": "proj-one-mind",
    "etag": "sha256:6f1c...64hex",
    "revision": 7,
    "warnings": [],
    "shadowed": []
  }
}
```

失败：

```json
{
  "ok": false,
  "error": {
    "code": "E_ETAG_MISMATCH",
    "message": "handoff was modified since it was read",
    "hint": "call mind_read to get the latest etag, then retry mind_checkpoint",
    "retryable": false,
    "details": {
      "current_etag": "sha256:...",
      "current_revision": 8,
      "updated_by": "dick/gemini-2.5-pro",
      "updated_at": "2026-12-21T10:30:00Z"
    }
  }
}
```

字段约定：

- `meta.contract_version`：本契约 SemVer；M1 固定 `"1.0.0"`。
- `meta.vault`：主结果所在 Vault；多 Vault 结果时为 `null` 或首个结果 Vault（`mind_search` 为 `null`，每个结果自带 `vault`）。
- `meta.etag` / `meta.revision`：单文档工具（`mind_read`、`mind_checkpoint`、`mind_log_session`、`mind_propose_decision`）必填；`mind_propose_decision` 的 `meta.etag` 为新决策的 ETag，被取代决策的 ETag 在 `data.superseded[]` 中。
- `meta.warnings`：字符串数组，元素为 `W_*` 码或带说明的对象；不改变 `ok`。
- `meta.shadowed`：同 `id` 多库落选副本列表（见 `FEDERATION_AND_SYNC.md` §5.2），无则为 `[]`。
- 所有时间字段为 RFC 3339 UTC 秒精度（`YYYY-MM-DDTHH:MM:SSZ`）。
- 所有路径为 Vault 相对 POSIX 路径。
- 失败时 `data` 字段**不存在**；成功时 `error` 字段**不存在**。

### 2.2 警告码

| 警告码 | 含义 |
| --- | --- |
| `W_SUPERSEDED` | 读取到 `superseded` 文档（`mind_read`），提示改读 `superseded_by` |
| `W_DANGLING_SUPERSESSION` | 取代链终点缺失或已归档 |
| `W_SHADOWED_DIVERGED` | 同 `id` 在多个 Vault 内容不同，已按优先级裁决 |
| `W_OFFLINE` | 远端不可达，本地操作已成功，`pending_sync: true` |
| `W_SYNC_PENDING` | 本地已提交但尚未推送 |
| `W_NO_GOAL` | 项目缺少 goal 卡，`mind_resume` 仍以 handoff 继续 |
| `W_NO_HANDOFF` | 项目缺少 handoff，`mind_resume` 以 goal/决策/会话继续 |
| `W_TRUNCATED` | 读取被 `max_bytes` 截断（`mind_read`） |
| `W_SESSION_LARGE` | 会话纪要 ≥ 16 KiB（接近 32 KiB 红线） |
| `W_UNKNOWN_FIELD` | Frontmatter 含未识别字段（已保留） |
| `W_DRAFT_EXCLUDED` | 存在 draft 文档但未纳入（未开启 `include_drafts`） |

### 2.3 错误码注册表

| 错误码 | 含义 | `retryable` | 典型修复 |
| --- | --- | --- | --- |
| `E_INVALID_ARGUMENT` | 入参不符合 JSON Schema、未知字段、语义非法（如 `supersedes` 缺 ETag） | false | 按 `details` 修正入参 |
| `E_NOT_FOUND` | 文档/项目/目标 Vault 不存在 | false | 检查 `id`/`project`/`vault`；必要时先创建 goal |
| `E_AMBIGUOUS_PATH` | `path` 在多个 Vault 命中不同 `id` 且未指定 `vault` | false | 指定 `vault` 或改用 `id` |
| `E_SCOPE_DENIED` | 路径不在 `read`/`write` 范围或命中 `deny` | false | 调整 Scope 配置 |
| `E_PRIVATE_DENIED` | 访问 `private/**`（硬红线） | false | 该内容仅人类可见 |
| `E_SECRET_EXPOSURE_BLOCKED` | 内容工具访问 `secrets/**` / `*.enc.yaml`（硬红线） | false | 使用 `mind_secret_list` 获取元数据 |
| `E_PLAINTEXT_SECRET` | 写入内容命中明文密钥模式（硬红线） | false | 改用密钥区（M2）或移除明文 |
| `E_ETAG_MISMATCH` | 乐观锁失败：文件已变更/已存在/不存在 | false（重读后可重试） | 重新 `mind_read`，用新 ETag 重试 |
| `E_SUPERSEDED_ALREADY` | `supersedes` 目标已 `superseded`/`archived` | false | 读取最新生效决策 |
| `E_SUPERSESSION_CYCLE` | 取代关系成环或链长 > 64 | false | 人工修正 `superseded_by` |
| `E_SUPERSESSION_TARGET_INVALID` | `supersedes` 目标非 decision 或状态非法 | false | 检查目标 ID |
| `E_CROSS_VAULT_SUPERSEDE` | 被取代决策不在目标 Vault | false | 指定与旧决策相同的 `vault` |
| `E_ROUTE_AMBIGUOUS` | 无法唯一确定写入 Vault | false | 增加 `[[routing.rules]]` 或显式 `vault` |
| `E_BUDGET_TOO_SMALL` | `max_tokens` 连 P0 核心内容都放不下 | false | 提高 `max_tokens` 至 `details.min_tokens` |
| `E_SESSION_TOO_LARGE` | 会话纪要超过 32 KiB / 正文 24 KiB | false | 精简纪要，原始内容走 `transcript_ref` |
| `E_SCHEMA_INVALID` | 生成内容未通过 Vault Schema 校验（`details.validation_code` 可携带 `VAULT_SPEC.md` §5 的细分码） | false | 修正入参字段 |
| `E_FILENAME_ID_MISMATCH` | 文件名与 `id`/`<ts>`/`<user>`/`<model>` 不一致（读路径出现在 `validation_errors`，写路径归入 `E_SCHEMA_INVALID`） | false | 按 `VAULT_SPEC.md` §3.2 修正 |
| `E_DUPLICATE_ID` | 同 Vault 出现重复 `id` / ADR 编号（索引与校验路径报告） | false | 人工修正重复文件 |
| `E_MISSING_SUPERSEDED_BY` | `status: superseded` 缺 `superseded_by`/`superseded_at`（索引与校验路径报告） | false | 补齐字段或修正状态 |
| `E_PLAINTEXT_SECRET_VALUE` | 密钥文件含明文值（M2 写入路径） | false | 使用 `onemind secret set` |
| `E_PROPOSAL_UNSUPPORTED` | 路径要求提案但后端不支持 | false | 更换后端或调整 `proposal_required` |
| `E_SYNC_CONFLICT` | Git 冲突，已隔离到 `conflict/*` | false（人工处理后） | 查看 `details.conflict_branch` |
| `E_SYNC_FAILED` | 同步失败（远端/认证/git） | true | 恢复后 `onemind sync`；本地写入已保留 |
| `E_INDEX_UNAVAILABLE` | 索引打开/重建失败 | true | 删除 `.onemind/index.db` 重建 |
| `E_INTERNAL` | 内部错误 | true | 携带 `details` 反馈 |

每个工具声明的「可能错误」是上表的子集；未列出的错误码不得由该工具返回（契约测试断言）。

### 2.4 乐观锁（ETag / revision）语义

- `etag` 格式：`"sha256:" + 64 位小写十六进制`，对文件完整字节（Frontmatter + 正文，UTF-8/LF）计算；人类在 Obsidian 的任何编辑都会改变它。
- `revision`：Frontmatter 整数，One-Mind 每次成功写入 `prev + 1`（新建为 1）；**仅作人类可读与审计，不作为并发校验依据**。
- `mind_checkpoint` 的 `expected_etag`：
  - `null`：表示「文件必须不存在」（首次创建）。若已存在 → `E_ETAG_MISMATCH`（`details.exists: true`、`details.current_etag`）。
  - 字符串：表示「文件当前 ETag 必须等于此值」。若文件不存在 → `E_ETAG_MISMATCH`（`details.exists: false`）；若不等 → `E_ETAG_MISMATCH`（`details.current_etag`、`current_revision`、`updated_by`、`updated_at`）。
  - 缺失该字段 → `E_INVALID_ARGUMENT`（写入工具必须显式携带，不提供「盲写」）。
- `mind_propose_decision` 的 `supersedes_expected_etags`：当 `supersedes` 非空时，**必须**为每个被取代 ID 提供 ETag；缺失任一 → `E_INVALID_ARGUMENT`；任一不符 → `E_ETAG_MISMATCH`，整笔操作（新 ADR + 所有旧 ADR 更新）不落盘。
- 冲突一律 **fail-closed**：不自动合并、不覆盖、不部分写入；返回当前状态供调用方重读后重试。
- 读取被 `max_bytes` 截断时，返回的仍是**完整文件**的 ETag；写工具只用 ETag 校验，不依赖读取正文。

### 2.5 幂等键

- 三个写工具（`mind_checkpoint`、`mind_log_session`、`mind_propose_decision`）接受可选 `idempotency_key`（1–128 字符，建议 UUID/ULID）。
- 语义：同一 Vault 内、同一工具、同一 `idempotency_key` 在 **24 小时**内重复调用，MUST 返回首次成功结果（相同 `data` 与 `meta.etag`/`revision`），不重复写入；首次调用失败不记录幂等结果。
- 存储：`.onemind/idempotency/<tool>-<sha256(key)>.json`（不入 Git），内容含 `result`、`created_at`、`expires_at`。
- 幂等键与 `expected_etag` 同时提供时：幂等命中优先返回首次结果（即使 ETag 已变化）。

### 2.6 Token 估算与裁剪（`mind_resume` / `mind_align`）

- 确定性估算器（`mind-core::tokens::estimate`，契约测试固定夹具）：
  ```text
  tokens(s) = ceil( CJK(s) * 1.0 + non_CJK(s) * 0.25 )
  ```
  其中 `CJK` = Unicode 范围：`U+3000–303F`、`U+3040–30FF`、`U+3400–4DBF`、`U+4E00–9FFF`、`U+AC00–D7AF`、`U+F900–FAFF`、`U+FF00–FFEF`；其余字符计入 `non_CJK`。按 Unicode 标量（char）计数。Markdown 标题、分隔符、列表符号全部计入。
- `max_tokens` 范围为工具 Schema 指定；实际估算 `tokens_estimate` 为返回 `pack`（或结构化内容序列化）的估算值。

### 2.7 路径与权限

- 所有工具遵循 `FEDERATION_AND_SYNC.md` §4 的 Scope 评估顺序；`private/**` 与 `secrets/**` 为硬拒绝。
- 写工具的 `vault` 省略时按 `FEDERATION_AND_SYNC.md` §3 路由；显式 `vault` 不做回退。
- `project` 正则：`^[a-z0-9]+(?:-[a-z0-9]+)*$`（≤ 48 字符）；`vault` 正则：`^[a-z0-9][a-z0-9-]{0,31}$`。
- 写工具的可选 `model` 字段（`^[a-z0-9]+(?:[._-][a-z0-9]+)*$`，≤ 48）用于记录 `author_model`；省略时取环境变量 `ONEMIND_MODEL`，仍为空则 `"unknown"`。`author` 取配置 `[general].actor`。

### 2.8 工具注解（MCP `annotations`）

| 工具 | `readOnlyHint` | `destructiveHint` | `idempotentHint` | `openWorldHint` |
| --- | --- | --- | --- | --- |
| `mind_align` | true | false | true | false |
| `mind_resume` | true | false | true | false |
| `mind_search` | true | false | true | false |
| `mind_read` | true | false | true | false |
| `mind_checkpoint` | false | true | false | false |
| `mind_log_session` | false | false | false（带幂等键时 true） | false |
| `mind_propose_decision` | false | true | false | false |
| `mind_secret_list` | true | false | true | false |

> `destructiveHint: true` 表示可能替换现有文档（`handoff` 就地更新；`propose_decision` 将旧 ADR 标记 `superseded`，但内容保留、Git 可追溯）。

---

## 3. 通用 Schema 片段（`$defs`）

以下 `$defs` 被各工具引用；实现时可直接嵌入各 `inputSchema` 的 `$defs`。

```json
{
  "$defs": {
    "slug": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
    "userSlug": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 },
    "modelSlug": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
    "vaultName": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "etag": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" },
    "rfc3339": { "type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" },
    "idempotencyKey": { "type": "string", "minLength": 1, "maxLength": 128 },
    "artifact": {
      "type": "object",
      "additionalProperties": false,
      "required": ["label", "ref", "kind"],
      "properties": {
        "label": { "type": "string", "minLength": 1, "maxLength": 120 },
        "ref": { "type": "string", "minLength": 1, "maxLength": 1024 },
        "kind": { "type": "string", "enum": ["pr", "file", "branch", "url", "other"] }
      }
    },
    "nextAction": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "action", "priority"],
      "properties": {
        "id": { "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,15}$" },
        "action": { "type": "string", "minLength": 1, "maxLength": 500 },
        "priority": { "type": "string", "enum": ["P0", "P1", "P2"] },
        "owner": { "$ref": "#/$defs/userSlug" }
      }
    },
    "blocker": {
      "type": "object",
      "additionalProperties": false,
      "required": ["id", "description"],
      "properties": {
        "id": { "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,15}$" },
        "description": { "type": "string", "minLength": 1, "maxLength": 500 },
        "owner": { "$ref": "#/$defs/userSlug" }
      }
    }
  }
}
```

---

## 4. 工具契约

### 4.1 `mind_align`

**用途**：加载项目的目标对齐卡与生效中的决策，确保新会话/新模型先对齐目标再干活。不包含 handoff 与会话（那是 `mind_resume` 的职责）。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["project"],
  "properties": {
    "project": { "$ref": "#/$defs/slug" },
    "vault": { "$ref": "#/$defs/vaultName" },
    "max_tokens": { "type": "integer", "minimum": 128, "maximum": 16000, "default": 2000 },
    "include_superseded": { "type": "boolean", "default": false },
    "include_drafts": { "type": "boolean", "default": false }
  },
  "$defs": { "slug": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 }, "vaultName": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" } }
}
```

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `project` | string | 项目 slug |
| `goal` | object | `{id, vault, path, title, north_star, owner, milestones[], non_goals[], constraints[], status, etag, revision, updated_at}` |
| `decisions` | array | 生效决策：`{id, vault, path, title, decision, decided_at, deciders[], supersedes[], etag, revision}`，按 `decided_at` 倒序；`include_superseded` 时追加 `superseded` 项并带 `status`/`superseded_by` |
| `draft_decisions` | array | 仅 `include_drafts: true` 时出现；元素同 `decisions` 并带 `status: "draft"` |
| `superseded_excluded` | integer | 被默认过滤掉的 `superseded` 决策数量 |
| `token_estimate` | integer | 返回内容估算 tokens |
| `truncated` | boolean | 是否因 `max_tokens` 裁剪 |
| `dropped` | array | `[{kind, id, reason: "budget"}]` |

**裁剪规则**：`goal`（`north_star` + 非 `done` 里程碑 + `non_goals` + `constraints`）为 P0，永不丢弃；若 P0 已超预算 → `E_BUDGET_TOO_SMALL`（`details.min_tokens`）。决策为 P1，按 `decided_at` 从旧到新丢弃整条；`truncated: true` 且记入 `dropped`。

**可能错误**：`E_INVALID_ARGUMENT`、`E_NOT_FOUND`（项目无 active goal）、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_SECRET_EXPOSURE_BLOCKED`、`E_ROUTE_AMBIGUOUS`、`E_BUDGET_TOO_SMALL`、`E_INDEX_UNAVAILABLE`、`E_INTERNAL`。

**警告**：`W_DRAFT_EXCLUDED`（有 draft 但未开启）、`W_SHADOWED_DIVERGED`。

---

### 4.2 `mind_resume`

**用途**：跨模型 3 秒续跑。按 Token 预算组装：**目标 → 生效决策 → handoff 快照 → 最近会话纪要 → 相关常青知识**，跳过 `superseded`/`archived`/`draft`。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["project"],
  "properties": {
    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "max_tokens": { "type": "integer", "minimum": 256, "maximum": 64000, "default": 4000 },
    "session_limit": { "type": "integer", "minimum": 0, "maximum": 20, "default": 5 },
    "focus": { "type": "string", "minLength": 1, "maxLength": 200 },
    "include_superseded": { "type": "boolean", "default": false }
  }
}
```

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `project` | string | 项目 slug |
| `pack` | string | 可直接注入模型上下文的 Markdown 续跑包（结构见下） |
| `sections` | array | 按包内顺序：`{tier: "P0"|"P1"|"P2"|"P3", kind, id, vault?, tokens, included: bool, reason?}` |
| `dropped` | array | `[{tier, kind, id, reason: "budget"}]` |
| `tokens_estimate` | integer | `pack` 的估算 tokens（≤ `max_tokens`） |
| `max_tokens` | integer | 本次生效预算 |
| `truncated` | boolean | 是否发生任何丢弃/省略 |
| `handoff` | object \| null | `{id, vault, path, etag, revision, updated_at}`；无则 `null` |
| `generated_at` | RFC3339 | 生成时间 |

`pack` 结构（固定顺序）：

```markdown
# Resume: <project>
> generated_at: <...> | tokens: <...>/<max_tokens> | truncated: <true|false>

## 1. Goal
- north_star: ...
- active milestone: ...
- non_goals: ...
- constraints: ...

## 2. Active Decisions
### ADR-0004 — <title>
- decided_at: ... | decision: ...
- supersedes: ADR-0002

## 3. Current Handoff
- current_state: ...
- branch: ...
- blockers: ...
- verified: ...
- open_questions: ...
- next_actions: ...

## 4. Recent Sessions
### <sess-id> (<ts>, <user>/<model>)
- summary: ...
- key_decisions: ...
- next_actions: ...

## 5. Related Knowledge
### <know-id> — <title>
- summary: ...
```

**裁剪优先级（确定性，从低到高丢弃）**：

| 层级 | 内容 | 裁剪顺序（先丢的在前） | 说明 |
| --- | --- | --- | --- |
| **P0**（永不丢弃） | `goal` 核心：`north_star` + 非 `done` 里程碑 + `non_goals` + `constraints`；`handoff` 的 `blockers` 与 `next_actions` | 不可丢 | 若 P0 估算已 > `max_tokens` → `E_BUDGET_TOO_SMALL`（`details.min_tokens = P0 估算`，`details.max_tokens`） |
| **P1** | `handoff` 的 `current_state`、`verified`、`artifacts`、`open_questions`；生效决策（`decided_at` 倒序） | ① 最旧决策 → ② `artifacts` → ③ `verified` → ④ `open_questions` → ⑤ `current_state`（最后手段，标记 `(omitted)`） | 决策逐条整条丢弃；`current_state` 被丢时仍保留标题占位 |
| **P2** | 最近会话纪要（按 `ts` 倒序，最多 `session_limit` 条） | 最旧 → 最新 | 每条含 `summary` + `key_decisions` + `next_actions` |
| **P3** | 相关常青知识（从 goal/决策/handoff 的 `[[Wikilinks]]` 与 `tags` 取，最多 5 条） | 尾部先丢 | 仅 `status: active` 且 `confidence != low` 优先 |

- `focus`：非空时，决策/知识/会话的排序在同层级内先按与 `focus` 的词面相关度（FTS5 匹配）再按时间倒序；不改变层级优先级。
- 无 `goal`：若有 `handoff`，继续并告警 `W_NO_GOAL`；无 `handoff`：若有 `goal`，继续并告警 `W_NO_HANDOFF`；两者皆无且无任何 active 决策 → `E_NOT_FOUND`（`hint: "create goals/<project>.md or handoffs/<project>.md"`）。
- 多 Vault：同 `id` 先按优先级裁决；`goal`/`handoff` 优先取路由默认 Vault，找不到时跨可读 Vault 按优先级查找。

**可能错误**：`E_INVALID_ARGUMENT`、`E_NOT_FOUND`、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_SECRET_EXPOSURE_BLOCKED`、`E_ROUTE_AMBIGUOUS`、`E_BUDGET_TOO_SMALL`、`E_INDEX_UNAVAILABLE`、`E_INTERNAL`。

**警告**：`W_NO_GOAL`、`W_NO_HANDOFF`、`W_DANGLING_SUPERSESSION`、`W_SHADOWED_DIVERGED`、`W_DRAFT_EXCLUDED`。

**示例（失败）**：

```json
{
  "ok": false,
  "error": {
    "code": "E_BUDGET_TOO_SMALL",
    "message": "max_tokens is smaller than the P0 core sections",
    "hint": "raise max_tokens to at least 412",
    "retryable": false,
    "details": { "min_tokens": 412, "max_tokens": 256 }
  }
}
```

---

### 4.3 `mind_search`

**用途**：跨 Vault 联合检索（SQLite FTS5 全文 + Frontmatter 过滤 + `[[Wikilinks]]` 1-hop 扩展）。默认排除 `superseded`/`archived`/`draft`，永不返回 `private/**` 与 `secrets/**`。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["query"],
  "properties": {
    "query": { "type": "string", "minLength": 1, "maxLength": 512 },
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "types": {
      "type": "array", "minItems": 1, "uniqueItems": true,
      "items": { "type": "string", "enum": ["goal", "decision", "handoff", "session", "knowledge"] }
    },
    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
    "status": {
      "type": "array", "minItems": 1, "uniqueItems": true,
      "items": { "type": "string", "enum": ["active", "draft", "superseded", "archived"] },
      "default": ["active"]
    },
    "limit": { "type": "integer", "minimum": 1, "maximum": 100, "default": 20 },
    "cursor": { "type": "string", "minLength": 1, "maxLength": 512 },
    "mode": { "type": "string", "enum": ["fts", "graph", "vector", "hybrid"], "default": "fts" },
    "depth": { "type": "integer", "minimum": 1, "maximum": 2, "default": 1 },
    "snippet": { "type": "boolean", "default": true }
  }
}
```

**模式语义**：

- `fts`：`query` 为 FTS5 MATCH 子集语法（词项、`"短语"`、`OR`、`NOT`、前缀 `term*`）；非法语法 → `E_INVALID_ARGUMENT`（`details.reason: "fts_syntax"`）。按 BM25 排序。
- `graph`：`query` 为 `id` 或 Vault 相对路径，返回该节点 `depth` 跳内的邻居（出链 + 入链），按距离与 `updated_at` 排序；目标不存在 → `E_NOT_FOUND`。
- `vector`（M3）：使用可插拔本地轻量语义嵌入（`Embedder` Trait，内嵌于 `.onemind/index.db` `doc_vectors` 表）计算余弦相似度排序，支持中英文跨语种及同义词召回；`private/**` 与 `secrets/**` 零索引零召回。
- `hybrid`（M3 RRF）：通过 **Reciprocal Rank Fusion（RRF）** 融合 FTS5 BM25 排名 + 本地向量余弦排名 + 1-hop `[[Wikilinks]]` 图谱邻居排名（去重并按联邦优先级裁决后降序返回）。

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `results` | array | 元素：`{id, type, vault, path, title, project, status, snippet, score, updated_at, etag, matched_by: "fts"|"graph"|"vector"|"hybrid"}` |
| `next_cursor` | string \| null | 下一页游标；无更多为 `null` |
| `total_estimate` | integer | 去重后估计总数 |
| `took_ms` | integer | 检索耗时（不含首次索引重建） |
| `mode` | string | 实际模式 |

- `snippet`：`snippet: true` 时为 FTS5 高亮片段（`<mark>` 包裹，≤ 300 字符，已剥离/转义 HTML）；`false` 时为 `null`。
- 结果按 `id` 去重：同 `id` 多库按优先级裁决，落选副本进 `meta.shadowed`；不同 `id` 同名路径各自保留。
- 分页游标：不透明字符串（base64url JSON：`{offset, query_hash, vault_fingerprint}`）；查询条件变化后旧游标 → `E_INVALID_ARGUMENT`（`details.reason: "cursor_mismatch"`）。
- 索引缺失/过期时自动增量或全量重建（受 `auto_reindex` 控制）；重建失败 → `E_INDEX_UNAVAILABLE`。

**可能错误**：`E_INVALID_ARGUMENT`、`E_NOT_FOUND`（仅 `mode=graph` 目标不存在）、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_SECRET_EXPOSURE_BLOCKED`、`E_INDEX_UNAVAILABLE`、`E_INTERNAL`。

**警告**：`W_SHADOWED_DIVERGED`、`W_UNKNOWN_FIELD`。

---

### 4.4 `mind_read`

**用途**：按 `id` 或 `path` 读取单篇文档的 Frontmatter、正文与 ETag；用于后续 `mind_checkpoint` 的乐观锁基准。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "anyOf": [ { "required": ["id"] }, { "required": ["path"] } ],
  "properties": {
    "id": { "type": "string", "minLength": 1, "maxLength": 128 },
    "path": { "type": "string", "minLength": 1, "maxLength": 512 },
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "max_bytes": { "type": "integer", "minimum": 256, "maximum": 1048576, "default": 262144 },
    "include_raw": { "type": "boolean", "default": false }
  }
}
```

- 同时提供 `id` 与 `path` 时必须指向同一文档，否则 `E_AMBIGUOUS_PATH`。
- `id` 跨 Vault 解析按优先级；落选副本进 `meta.shadowed`。`path` 未指定 `vault` 且多库命中不同 `id` → `E_AMBIGUOUS_PATH`。
- `path` 命中 `private/**` → `E_PRIVATE_DENIED`；命中 `secrets/**` 或 `*.enc.yaml` → `E_SECRET_EXPOSURE_BLOCKED`。

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | string | 文档 ID |
| `type` | enum | `goal` \| `decision` \| `handoff` \| `session` \| `knowledge` |
| `title` | string | 标题 |
| `project` | string \| null | 项目 slug / `"*"` / `null` |
| `status` | enum | `active` \| `draft` \| `superseded` \| `archived` |
| `vault` | string | 所在 Vault |
| `path` | string | Vault 相对路径 |
| `etag` | string | 完整文件 ETag（与 `meta.etag` 相同） |
| `revision` | integer | Frontmatter `revision` |
| `created_at` / `updated_at` | RFC3339 | 时间 |
| `author` / `author_model` | string | 最近写入者 |
| `frontmatter` | object | 完整解析后的 Frontmatter（含扩展字段） |
| `body` | string | 正文（不含 Frontmatter）；超 `max_bytes` 时按字符边界截断并置 `truncated: true` |
| `truncated` | boolean | 是否截断 |
| `raw` | string | 仅 `include_raw: true` 时出现；完整原始文本（受 `max_bytes` 上限保护，超限同样截断） |
| `superseded` | object \| null | `{superseded_by, superseded_at}`；非 `superseded` 为 `null` |
| `links` | array | 解析出的链接：`[{raw, target, vault?, resolved_id?, resolved_path?, status: "resolved"|"unresolved"}]` |
| `validation_errors` | array | 校验错误码列表（读路径容错，不阻断返回） |

**可能错误**：`E_INVALID_ARGUMENT`、`E_NOT_FOUND`、`E_AMBIGUOUS_PATH`、`E_PRIVATE_DENIED`、`E_SECRET_EXPOSURE_BLOCKED`、`E_SCOPE_DENIED`、`E_INTERNAL`。

**警告**：`W_SUPERSEDED`、`W_TRUNCATED`、`W_SHADOWED_DIVERGED`、`W_UNKNOWN_FIELD`、`W_DANGLING_SUPERSESSION`。

---

### 4.5 `mind_checkpoint`

**用途**：更新（或首次创建）项目的续跑快照 `handoffs/<project>.md`。带 **ETag 乐观锁**，冲突 fail-closed。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["project", "expected_etag", "current_state", "next_actions"],
  "properties": {
    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "expected_etag": {
      "anyOf": [
        { "type": "null" },
        { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" }
      ]
    },
    "current_state": { "type": "string", "minLength": 1, "maxLength": 4000 },
    "next_actions": {
      "type": "array", "maxItems": 20,
      "items": {
        "type": "object", "additionalProperties": false,
        "required": ["id", "action", "priority"],
        "properties": {
          "id": { "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,15}$" },
          "action": { "type": "string", "minLength": 1, "maxLength": 500 },
          "priority": { "type": "string", "enum": ["P0", "P1", "P2"] },
          "owner": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }
        }
      }
    },
    "blockers": {
      "type": "array", "maxItems": 20,
      "items": {
        "type": "object", "additionalProperties": false,
        "required": ["id", "description"],
        "properties": {
          "id": { "type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,15}$" },
          "description": { "type": "string", "minLength": 1, "maxLength": 500 },
          "owner": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }
        }
      }
    },
    "artifacts": {
      "type": "array", "maxItems": 50,
      "items": {
        "type": "object", "additionalProperties": false,
        "required": ["label", "ref", "kind"],
        "properties": {
          "label": { "type": "string", "minLength": 1, "maxLength": 120 },
          "ref": { "type": "string", "minLength": 1, "maxLength": 1024 },
          "kind": { "type": "string", "enum": ["pr", "file", "branch", "url", "other"] }
        }
      }
    },
    "verified": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 } },
    "open_questions": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 } },
    "branch": { "anyOf": [ { "type": "null" }, { "type": "string", "minLength": 1, "maxLength": 200 } ] },
    "session_refs": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^sess-[0-9]{8}-[0-9]{4}-[a-z0-9-]+-[a-z0-9._-]+-[0-9a-f]{4}$" } },
    "model": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
    "dry_run": { "type": "boolean", "default": false },
    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
  }
}
```

**语义**：

1. 按路由确定目标 Vault 与路径 `handoffs/<project>.md`；Scope 校验；pull/rebase（`pull_before_write`）。
2. 读取当前文件（若存在）计算 ETag，按 §2.4 校验 `expected_etag`；不符 → `E_ETAG_MISMATCH`（`details` 含 `exists`、`current_etag`、`current_revision`、`updated_by`、`updated_at`）。
3. 合并写回：`created_at` 保留首次值（新建取当前时间）；`updated_at` 取当前时间；`revision = prev + 1`（新建 1）；`author`/`author_model` 取当前 actor；`status` 新建为 `active`（更新保留原 `status`，若原为 `archived` 则重新置 `active` 并告警 `W_REACTIVATED`）；未在入参中提供的可选字段（`blockers`/`artifacts`/`verified`/`open_questions`/`branch`/`session_refs`）在更新时**清空为默认值**（`[]` / `null`），即 `mind_checkpoint` 是「整份快照替换」而非增量补丁；`next_actions` 的 `id` 必须唯一，`blockers` 的 `id` 必须唯一，否则 `E_INVALID_ARGUMENT`。
4. 原子写（临时文件 + `rename`）→ 提交 → 推送（失败不阻塞，`pending_sync: true` + `W_OFFLINE`/`W_SYNC_PENDING`）。
5. `dry_run: true`：执行 1–3 的校验与序列化，不落盘、不提交；返回计算后的 `etag`（新内容哈希）、`revision`（预期值）、`valid: true`。
6. 写入内容命中明文密钥模式 → `E_PLAINTEXT_SECRET`，不落盘。

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | string | `handoff-<project>` |
| `vault` | string | 目标 Vault |
| `path` | string | `handoffs/<project>.md` |
| `etag` | string | 写入后（或 `dry_run` 预期）的 ETag |
| `revision` | integer | 写入后的 `revision` |
| `created` | boolean | 是否首次创建 |
| `committed` | boolean | 是否已生成本地 Git 提交（`dry_run` 为 false；本机 `git` 不可用时为 false，仍 `ok: true`） |
| `pending_sync` | boolean | 本地成功但尚未推送（含尚未提交） |
| `sync` | object | `{backend: "git"|"none", state: "clean"|"ahead"|"offline"|"pending", conflict_branch: string|null}` |
| `dry_run` | boolean | 是否演练 |

**可能错误**：`E_INVALID_ARGUMENT`、`E_ETAG_MISMATCH`、`E_ROUTE_AMBIGUOUS`、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_PLAINTEXT_SECRET`、`E_SCHEMA_INVALID`、`E_SYNC_CONFLICT`、`E_INTERNAL`。

**警告**：`W_OFFLINE`、`W_SYNC_PENDING`、`W_REACTIVATED`。

**示例（冲突）**：

```json
{
  "ok": false,
  "error": {
    "code": "E_ETAG_MISMATCH",
    "message": "handoff was modified since it was read",
    "hint": "call mind_read for handoffs/one-mind.md to obtain the latest etag, then retry",
    "retryable": false,
    "details": {
      "vault": "proj-one-mind",
      "path": "handoffs/one-mind.md",
      "exists": true,
      "expected_etag": "sha256:aaaa...",
      "current_etag": "sha256:bbbb...",
      "current_revision": 8,
      "updated_by": "dick/gemini-2.5-pro",
      "updated_at": "2026-12-21T10:30:00Z"
    }
  }
}
```

---

### 4.6 `mind_log_session`

**用途**：新增一条按 actor 分片的会话纪要；只增不改，主仓轻量化红线由服务端强制。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["project", "summary", "user", "model", "client"],
  "properties": {
    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "user": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 },
    "model": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
    "client": { "type": "string", "pattern": "^[a-z0-9][a-z0-9._-]{0,47}$" },
    "summary": { "type": "string", "minLength": 1, "maxLength": 500 },
    "key_decisions": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 }, "default": [] },
    "artifacts": {
      "type": "array", "maxItems": 50, "default": [],
      "items": {
        "type": "object", "additionalProperties": false,
        "required": ["label", "ref", "kind"],
        "properties": {
          "label": { "type": "string", "minLength": 1, "maxLength": 120 },
          "ref": { "type": "string", "minLength": 1, "maxLength": 1024 },
          "kind": { "type": "string", "enum": ["pr", "file", "branch", "url", "other"] }
        }
      }
    },
    "open_questions": { "type": "array", "maxItems": 50, "items": { "type": "string", "minLength": 1, "maxLength": 500 }, "default": [] },
    "next_actions": { "type": "array", "maxItems": 20, "items": { "type": "string", "minLength": 1, "maxLength": 300 }, "default": [] },
    "transcript_ref": {
      "anyOf": [
        { "type": "null" },
        {
          "type": "object", "additionalProperties": false,
          "required": ["store", "uri", "sha256", "bytes"],
          "properties": {
            "store": { "type": "string", "enum": ["local", "s3", "r2"] },
            "uri": { "type": "string", "minLength": 1, "maxLength": 1024 },
            "sha256": { "type": "string", "pattern": "^[0-9a-f]{64}$" },
            "bytes": { "type": "integer", "minimum": 0 }
          }
        }
      ]
    },
    "tags": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }, "default": [] },
    "ts": { "type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" },
    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
  }
}
```

**语义**：

1. `ts` 省略时取当前 UTC 秒精度；`created_at = updated_at = ts`，`revision = 1`，`status = active`，`author = user`，`author_model = model`。
2. 生成 `shortid`（4 位小写 hex，随机；与已有文件碰撞则重试，最多 8 次，仍失败 → `E_INTERNAL`）；文件名 `<ts>-<user>-<model>-<shortid>.md`，`<ts>` = UTC `YYYYMMDD-HHMM`，目录 `sessions/<YYYY-MM>/`；`id = sess-<ts>-<user>-<model>-<shortid>`。
3. 正文按固定模板生成（`## Summary` / `## Key Decisions` / `## Artifacts` / `## Open Questions` / `## Next Actions`），列表为空时该节写 `- （无）` 或省略（实现固定为写 `（无）`，便于稳定快照）。
4. 大小红线：序列化后总字节 > 32768 或正文 > 24576 → `E_SESSION_TOO_LARGE`（`details: {bytes, body_bytes, limit_bytes: 32768, body_limit_bytes: 24576}`），不落盘；≥ 16384 字节成功并告警 `W_SESSION_LARGE`。
5. 明文密钥模式命中 → `E_PLAINTEXT_SECRET`（扫描 `summary`/`key_decisions`/`artifacts`/`open_questions`/`next_actions`/`tags`）。
6. **只增不改**：目标文件若已存在（理论上仅 shortid 碰撞）不覆盖，重新生成 shortid；幂等键命中时直接返回首次结果。
7. 原子写 → 提交（仅该新文件）→ 推送（失败不阻塞）。
8. 正文/字段中若包含原始多轮对话特征（如连续超长文本）由 4 的字节上限兜底；服务端不解析语义。

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `id` | string | `sess-...` |
| `vault` | string | 目标 Vault |
| `path` | string | `sessions/<YYYY-MM>/<ts>-<user>-<model>-<shortid>.md` |
| `etag` | string | 新文件 ETag |
| `revision` | integer | 固定 `1` |
| `created` | boolean | 固定 `true` |
| `committed` | boolean | 是否已本地提交 |
| `pending_sync` | boolean | 是否待推送 |
| `sync` | object | 同 `mind_checkpoint` |
| `bytes` | integer | 写入文件总字节 |
| `limit_bytes` | integer | 固定 `32768` |
| `body_bytes` | integer | 正文字节数 |

**可能错误**：`E_INVALID_ARGUMENT`、`E_ROUTE_AMBIGUOUS`、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_PLAINTEXT_SECRET`、`E_SESSION_TOO_LARGE`、`E_SCHEMA_INVALID`、`E_SYNC_CONFLICT`、`E_INTERNAL`。

**警告**：`W_SESSION_LARGE`、`W_OFFLINE`、`W_SYNC_PENDING`。

---

### 4.7 `mind_propose_decision`

**用途**：新建 ADR，并可选地**原子取代**一个或多个旧 ADR（时间覆盖）。是「记录决策 / 覆盖旧决策」的唯一写入口。

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["project", "title", "decision", "context", "consequences"],
  "properties": {
    "project": { "anyOf": [ { "const": "*" }, { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 } ] },
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "title": { "type": "string", "minLength": 3, "maxLength": 200 },
    "decision": { "type": "string", "minLength": 1, "maxLength": 1000 },
    "context": { "type": "string", "minLength": 1, "maxLength": 8000 },
    "consequences": { "type": "string", "minLength": 1, "maxLength": 8000 },
    "alternatives": {
      "type": "array", "maxItems": 20, "default": [],
      "items": {
        "type": "object", "additionalProperties": false,
        "required": ["option", "why_rejected"],
        "properties": {
          "option": { "type": "string", "minLength": 1, "maxLength": 500 },
          "why_rejected": { "type": "string", "minLength": 1, "maxLength": 1000 }
        }
      }
    },
    "supersedes": { "type": "array", "maxItems": 20, "uniqueItems": true, "default": [], "items": { "type": "string", "pattern": "^ADR-[0-9]{4}$" } },
    "supersedes_expected_etags": {
      "type": "object", "default": {},
      "additionalProperties": { "type": "string", "pattern": "^sha256:[0-9a-f]{64}$" }
    },
    "deciders": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }, "default": [] },
    "tags": { "type": "array", "maxItems": 20, "items": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 32 }, "default": [] },
    "decided_at": { "type": "string", "format": "date-time", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$" },
    "model": { "type": "string", "pattern": "^[a-z0-9]+(?:[._-][a-z0-9]+)*$", "maxLength": 48 },
    "idempotency_key": { "type": "string", "minLength": 1, "maxLength": 128 }
  }
}
```

**语义**：

1. 路由：`project`（`"*"` 表示联邦级）+ `vault`（可选）；目标 Vault 必须在 `decisions/` 有写权限；pull/rebase。
2. 取代校验（`supersedes` 非空时）：
   - 必须为每个被取代 ID 提供 `supersedes_expected_etags` 条目，否则 `E_INVALID_ARGUMENT`（`details.reason: "missing_expected_etag"`）；
   - 每个目标必须存在于**同一目标 Vault**（否则 `E_NOT_FOUND` / `E_CROSS_VAULT_SUPERSEDE`），`type: decision`、`status: active`、无 `superseded_by`（否则 `E_SUPERSEDED_ALREADY`）；
   - 读取每个目标计算 ETag，与预期不符 → `E_ETAG_MISMATCH`（`details.targets: [{id, expected_etag, current_etag, ...}]`），整笔不落盘；
   - 现有取代图必须无环且链长 ≤ 64（否则 `E_SUPERSESSION_CYCLE`）；
   - 同一 ID 不得重复出现在 `supersedes`（Schema `uniqueItems`）。
3. 编号分配：在 Vault 写锁 + pull/rebase 后取 `max(现有 ADR 编号) + 1`（4 位零填充，`0001`–`9999`；超过 `9999` → `E_INTERNAL`）；`<slug>` 由 `title` 生成（kebab，≤ 48；与同编号文件冲突时截断追加短哈希）。
4. 写入内容：
   - 新 ADR：`status: active`、`created_at = updated_at = decided_at`（`decided_at` 省略时取当前时间）、`revision: 1`、`author`/`author_model` 取当前 actor（`model` 入参或环境变量）、`deciders` 缺省为 `[author]`、`supersedes` 为入参列表、`alternatives` 等；
   - 每个被取代 ADR：`status: superseded`、`superseded_by: <新 ID>`、`superseded_at: <新 decided_at>`、`updated_at: 当前时间`、`revision += 1`；其余字段原样保留。
5. 原子性：写 `.onemind/journal/<op-id>.json` → 先写新 ADR → 再逐个标记旧 ADR → 同一 Git 提交（`decision(<project>): ...`）→ 推送；任一步失败按 `VAULT_SPEC.md` §3.7 恢复，不留「旧已 superseded 而新缺失」的状态。
6. 提案流：若 `decisions/**` 命中 `proposal_required` 且后端支持 → 在 `proposal/<actor>-<ts>` 分支上完成上述写入与提交并推送，不改主分支，`data.proposal_branch` 返回分支名；后端不支持 → `E_PROPOSAL_UNSUPPORTED`。
7. `title`/`decision`/`context`/`consequences` 等命中明文密钥模式 → `E_PLAINTEXT_SECRET`。
8. 幂等键：命中返回首次结果（含同一 ADR 编号与 ETag）。

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `decision` | object | `{id, vault, path, etag, revision, status, decided_at, supersedes[]}` |
| `superseded` | array | `[{id, path, etag, revision, status: "superseded", superseded_by}]` |
| `committed` | boolean | 是否已提交 |
| `proposal_branch` | string \| null | 提案分支名；未走提案流为 `null` |
| `merged` | boolean | 提案流下为 `false`；直接写为 `true` |
| `pending_sync` | boolean | 是否待推送 |
| `sync` | object | 同 `mind_checkpoint` |

**可能错误**：`E_INVALID_ARGUMENT`、`E_NOT_FOUND`、`E_ETAG_MISMATCH`、`E_SUPERSEDED_ALREADY`、`E_SUPERSESSION_CYCLE`、`E_SUPERSESSION_TARGET_INVALID`、`E_CROSS_VAULT_SUPERSEDE`、`E_ROUTE_AMBIGUOUS`、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_PLAINTEXT_SECRET`、`E_PROPOSAL_UNSUPPORTED`、`E_SCHEMA_INVALID`、`E_SYNC_CONFLICT`、`E_INTERNAL`。

**警告**：`W_OFFLINE`、`W_SYNC_PENDING`、`W_SHADOWED_DIVERGED`（取代目标存在跨库同 ID 副本时）。

---

### 4.8 `mind_secret_list`

**用途**：列出当前 Vault/作用域下可用的密钥**元数据**（句柄、用途、键名、是否可解密），供模型知道「有哪些密钥句柄可用于受控执行」。**严禁返回明文值，也不得解密值。**

**入参 JSON Schema**：

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "vault": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]{0,31}$" },
    "scope": { "type": "string", "enum": ["personal", "team", "project"] },
    "project": { "type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$", "maxLength": 48 },
    "include_unavailable": { "type": "boolean", "default": false }
  }
}
```

- **不接受** `reveal` / `decrypt` / `handle` / `value` 等字段（`additionalProperties: false` → 一律 `E_INVALID_ARGUMENT`）；这是契约测试的必测负例。
- 过滤：`vault` 指定时只列该 Vault；`scope` 按 Vault `kind` 过滤；`project` 按 Vault 的 `projects` 匹配；`include_unavailable: false` 时省略本机无对应 age 私钥（`available: false`）的条目。
- 不存在的 Vault → `E_NOT_FOUND`；未初始化密钥区（无 `secrets/` 或无 `secrets/*.enc.yaml`）→ **成功**返回 `initialized: false, secrets: [], count: 0`（M1 占位实现即此行为）。

**返回 `data`**：

| 字段 | 类型 | 说明 |
| --- | --- | --- |
| `initialized` | boolean | 该 Vault 密钥区是否已初始化（存在 `.sops.yaml` 或 `secrets/*.enc.yaml`） |
| `secrets` | array | 元素：`{handle, name, purpose, vault, kind, owner, rotated_at, format, available, key_names[]}` |
| `count` | integer | 返回条数 |

- `handle`：`secret://<vault>/<name>`。
- `key_names`：`data` 映射的**键名**（如 `["GITHUB_TOKEN"]`），仅元数据，便于 `onemind run --secret <handle>` 了解注入的环境变量名；**不包含值**。
- `available`：本机是否存在可解密该文件的 age 私钥（只检查公钥/密钥环匹配，**不执行解密**）；`false` 不代表密钥无效。
- 响应中**永不出现**：`ENC[...]` 之外的任何 `data` 值、明文、私钥、密文片段。`mind-secret` 实现 MUST 在解析 YAML 后立即丢弃 `data` 的值（只保留键名），从类型层面保证无法序列化出去。

**可能错误**：`E_INVALID_ARGUMENT`、`E_NOT_FOUND`、`E_SCOPE_DENIED`、`E_PRIVATE_DENIED`、`E_INTERNAL`。

**警告**：`W_SECRET_KEY_MISSING`（本机无匹配 age 私钥，仅提示）。

**示例（成功）**：

```json
{
  "ok": true,
  "data": {
    "initialized": true,
    "secrets": [
      {
        "handle": "secret://team-core/github-readonly",
        "name": "github-readonly",
        "purpose": "读取私有仓库与 PR 状态的只读 token",
        "vault": "team-core",
        "kind": "team",
        "owner": "dick",
        "rotated_at": "2026-12-21T00:00:00Z",
        "format": "env",
        "available": true,
        "key_names": ["GITHUB_TOKEN"]
      }
    ],
    "count": 1
  },
  "meta": { "contract_version": "1.0.0", "vault": "team-core", "warnings": [], "shadowed": [] }
}
```

---

## 5. 工具 × 错误码矩阵

| 错误码 | align | resume | search | read | checkpoint | log_session | propose_decision | secret_list |
| --- | :-: | :-: | :-: | :-: | :-: | :-: | :-: | :-: |
| `E_INVALID_ARGUMENT` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `E_NOT_FOUND` | ✓ | ✓ | ✓(graph) | ✓ |  |  | ✓ | ✓ |
| `E_AMBIGUOUS_PATH` |  |  |  | ✓ |  |  |  |  |
| `E_SCOPE_DENIED` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `E_PRIVATE_DENIED` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| `E_SECRET_EXPOSURE_BLOCKED` | ✓ | ✓ | ✓ | ✓ |  |  |  |  |
| `E_PLAINTEXT_SECRET` |  |  |  |  | ✓ | ✓ | ✓ |  |
| `E_ETAG_MISMATCH` |  |  |  |  | ✓ |  | ✓ |  |
| `E_SUPERSEDED_ALREADY` |  |  |  |  |  |  | ✓ |  |
| `E_SUPERSESSION_CYCLE` |  |  |  |  |  |  | ✓ |  |
| `E_SUPERSESSION_TARGET_INVALID` |  |  |  |  |  |  | ✓ |  |
| `E_CROSS_VAULT_SUPERSEDE` |  |  |  |  |  |  | ✓ |  |
| `E_ROUTE_AMBIGUOUS` | ✓ | ✓ |  |  | ✓ | ✓ | ✓ |  |
| `E_BUDGET_TOO_SMALL` | ✓ | ✓ |  |  |  |  |  |  |
| `E_SESSION_TOO_LARGE` |  |  |  |  |  | ✓ |  |  |
| `E_SCHEMA_INVALID` |  |  |  |  | ✓ | ✓ | ✓ |  |
| `E_FILENAME_ID_MISMATCH` |  |  |  |  |  |  |  |  |
| `E_DUPLICATE_ID` |  |  |  |  |  |  |  |  |
| `E_MISSING_SUPERSEDED_BY` |  |  |  |  |  |  |  |  |
| `E_PROPOSAL_UNSUPPORTED` |  |  |  |  |  |  | ✓ |  |
| `E_SYNC_CONFLICT` |  |  |  |  | ✓ | ✓ | ✓ |  |
| `E_INDEX_UNAVAILABLE` | ✓ | ✓ | ✓ |  |  |  |  |  |
| `E_INTERNAL` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |

> `E_SYNC_FAILED` 仅由 `onemind sync` CLI 返回，**不**作为任何 MCP 工具的业务错误：远端不可达、认证失败、甚至本机 `git` 不可用时，写工具仍完成本地文件原子写并返回 `ok: true`、`pending_sync: true`、`committed: false` + 警告 `W_SYNC_PENDING`（由后续 `onemind sync` 补提交/推送）。`E_FILENAME_ID_MISMATCH` / `E_DUPLICATE_ID` / `E_MISSING_SUPERSEDED_BY` 为 Vault 校验细分码，读路径经 `mind_read.validation_errors` 与 `mind_search` 警告暴露，写工具前置阻止时统一返回 `E_SCHEMA_INVALID` 并在 `details.validation_code` 携带细分码。

---

## 6. 零明文安全红线

### 6.1 存储红线

1. 密钥只允许存在于 `secrets/<name>.enc.yaml`，且每个 `data` 值 MUST 为 SOPS 密文（`ENC[...]`）；顶层元数据与 `data` 键名明文。
2. 加密接收方（age 公钥/别名）只在 Vault 根 `.sops.yaml` 的 `creation_rules` 中声明；支持按路径/成员分权（不同文件不同 recipients）。
3. `secrets/**` 永不进入 FTS 索引；`.onemind/index.db` 中不得出现任何密文或明文值。
4. 写入/提交护栏：`mind_checkpoint`、`mind_log_session`、`mind_propose_decision` 在落盘前扫描内容；命中明文密钥模式 → `E_PLAINTEXT_SECRET`，不落盘。M2 在 Git 提交前增加一次 pre-commit 级复扫（覆盖 CLI 写入与 `onemind secret` 误操作）。
5. 实现路线（M2 设计约定）：`mind-secret` 使用 Rust `age` crate 原生加解密，兼容 SOPS 的 YAML + `ENC[AES256_GCM,...]` 子集格式；CI 用真实 `sops` CLI 生成测试向量做互操作验证。**运行时不依赖 `sops` 二进制**（保持单二进制）；若 M2 实现发现格式互操作成本过高，需在 M2 启动前向人类报告并改走「可选外部 `sops`」方案。

### 6.2 明文密钥模式（守卫正则集，M1 起生效）

对写入文本（不含 `secrets/**` 路径）匹配以下任一模式即拒绝（大小写敏感，除非注明）：

| 名称 | 模式（示例，实现使用等价 RE2） |
| --- | --- |
| PEM 私钥 | `-----BEGIN (RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----` |
| age 私钥 | `AGE-SECRET-KEY-1[0-9A-Z]{20,}` |
| GitHub token | `gh[pousr]_[A-Za-z0-9]{36,}` 或 `github_pat_[A-Za-z0-9_]{40,}` |
| OpenAI/Anthropic 风格 key | `sk-[A-Za-z0-9_-]{20,}` |
| AWS Access Key ID | `AKIA[0-9A-Z]{16}` |
| Slack token | `xox[baprs]-[A-Za-z0-9-]{10,}` |
| 通用私钥赋值 | `(?i)(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{16,}` |

- 守卫仅作用于 One-Mind 写工具与提交护栏；**不**拦截人类在 Obsidian 的编辑（人类可用 `.onemind` 之外的私有方式管理；`onemind status` 会给出 `W_PLAINTEXT_SECRET` 提示）。
- 无模型侧覆盖开关（不提供 `force` / `allow_secret` 参数）；误报时人类可改写措辞或改用密钥区。

### 6.3 `SecretBroker` 句柄协议

- 句柄语法：`secret://<vault>/<name>`（`<vault>`、`<name>` 同 §2.7 正则）。
- **MCP 面只暴露元数据**：`mind_secret_list` 是唯一触及密钥区的 MCP 工具，只读元数据与 `data` 键名；不存在任何「解析句柄返回明文」的 MCP 工具（V1/M2 均不提供）。
- **明文解析只发生在受控执行边界**（M2）：`onemind run --secret <handle> [--secret ...] -- <cmd>` 由 `mind-secret` 在子进程启动前按句柄解密，并以环境变量注入子进程（`format: env` 时键名即环境变量名；`format: raw` 时通过匿名管道/临时内存传递，具体见 M2 实现）；子进程 `stdout`/`stderr` 做脱敏兜底（已知明文值替换为 `***`）。
- 明文 MUST NOT：写入日志、写入 `.onemind/`、进入 MCP 响应、进入模型对话上下文、出现在错误 `message`/`details` 中。
- `mind_secret_list` 的 `available` 只做公钥/密钥环匹配检查，**不得**为判断可用性而解密。
- M1 范围：`mind_secret_list` 已注册，`mind-secret` 为占位 crate，未初始化时返回 `{initialized: false, secrets: [], count: 0}`；`onemind run --secret` 在 M2 实现。M1 写工具的明文守卫（§6.2）必须生效。

---

## 7. 契约测试清单（M1 必须全绿）

1. **Schema 校验**：每个工具至少 1 个合法夹具 + 3 个非法夹具（缺必填、类型错、未知字段）；`additionalProperties: false` 全覆盖；`mind_secret_list` 传 `reveal`/`value`/`handle` 必须 `E_INVALID_ARGUMENT`。
2. **信封**：成功/失败信封字段完整；失败时 `isError: true` 且 `structuredContent.ok == false`；业务错误不走 JSON-RPC `error`。
3. **ETag 乐观锁**（`mind_checkpoint`）：
   - `expected_etag: null` 创建成功；已存在再传 `null` → `E_ETAG_MISMATCH`（`exists: true`）；
   - 正常更新成功，`revision` +1，`created_at` 不变；
   - 并发：A 读 ETag → B 写成功 → A 以旧 ETag 写 → `E_ETAG_MISMATCH` 且文件仍为 B 的内容；
   - 人类编辑（直接改字节不改 `revision`）后旧 ETag 失败；
   - 缺 `expected_etag` → `E_INVALID_ARGUMENT`；
   - 更新时未提供的可选字段被清空（整份替换语义）。
4. **`mind_propose_decision` 时间覆盖**：
   - 无 `supersedes` 新建：编号递增、`status: active`；
   - 取代 1 个 / 多个：新 ADR `supersedes` 列表正确，旧 ADR `status: superseded`、`superseded_by`、`superseded_at`、`revision +1`；单次 Git 提交包含全部文件；
   - 缺 `supersedes_expected_etags` → `E_INVALID_ARGUMENT`；ETag 错 → `E_ETAG_MISMATCH` 且新 ADR 未创建、旧 ADR 未变；
   - 目标已 superseded → `E_SUPERSEDED_ALREADY`；跨 Vault → `E_CROSS_VAULT_SUPERSEDE`；
   - 人工构造环 → `E_SUPERSESSION_CYCLE`；
   - 崩溃注入（journal 恢复）：任一时点中断后，不出现「旧已 superseded 且新 ADR 不存在」。
5. **`mind_resume` 预算裁剪**：
   - 固定夹具（含中文 + 英文）`tokens_estimate` 等于按 §2.6 公式手算值；
   - 小预算时按 P3→P2→P1 顺序整项丢弃，`sections`/`dropped` 与实际 `pack` 一致；
   - P0 超预算 → `E_BUDGET_TOO_SMALL` 且 `details.min_tokens` 精确等于 P0 估算；
   - `superseded` 决策默认不出现；`include_superseded: true` 时出现在非有效区；
   - `session_limit` 生效；`focus` 改变同层排序但不跨层；
   - 无 goal 有 handoff → `W_NO_GOAL`；两者皆无 → `E_NOT_FOUND`。
6. **`mind_log_session` 红线**：
   - 正常写入路径/ID/文件名/模板正确；同参数二次调用（无幂等键）生成新 shortid 新文件；带幂等键返回首次结果；
   - 超 32 KiB / 正文超 24 KiB → `E_SESSION_TOO_LARGE` 且无文件落盘；
   - 含 PEM / `ghp_` / `AGE-SECRET-KEY-` → `E_PLAINTEXT_SECRET`；
   - 只增不改：已存在文件永不覆盖。
7. **`mind_secret_list` 零明文**：
   - 夹具 `secrets/github-readonly.enc.yaml`（值全为 `ENC[...]`）→ 返回句柄/用途/`key_names`，响应 JSON 中不出现任何 `ENC[` 或明文值；
   - 把明文值放入 `data` 的夹具 → 解析阶段即拒绝/跳过并告警（`E_PLAINTEXT_SECRET_VALUE` 或 `W`，M2 实现断言）；
   - 未初始化 → `initialized: false` 成功；
   - `available` 不触发解密（用 mock 解密器断言调用次数 0）。
8. **Scope 与隐私**：`mind_read`/`mind_search` 访问 `private/**` → `E_PRIVATE_DENIED`；访问 `secrets/**` → `E_SECRET_EXPOSURE_BLOCKED`；`mind_search` 索引中不存在这两个目录的条目；`mind_align`/`mind_resume` 同样不泄露。
9. **`mind_search`**：FTS5 语法、分页游标（条件变更 `cursor_mismatch`）、多 Vault 去重与 `meta.shadowed`、`mode=graph` 1–2 跳、`hybrid` 去重排序、`types`/`project`/`status` 过滤。
10. **`mind_read`**：`id` 与 `path` 一致性校验；截断仍返回完整 ETag；`superseded` 文档带 `W_SUPERSEDED` 与 `superseded` 字段；`links` 解析（同库/跨库/ID/未解析）。
11. **幂等键**：24h 内重复返回首次结果；过期后重新执行；失败不写幂等记录。
12. **离线降级**：远端不可达时三个写工具返回 `ok: true`、`pending_sync: true`、`W_OFFLINE`，本地文件与提交存在。

---

## 8. 版本与演进

- 契约版本采用 SemVer，当前 `1.0.0`；`meta.contract_version` 必返。
- 兼容铁律：**只加不改不删**。新增工具、新增可选入参、新增可选返回字段、新增错误码/警告码为 minor；删除/重命名字段、收紧 Schema、改变语义为 major，需附迁移路径与弃用期。
- `inputSchema` 的 `additionalProperties: false` 意味着旧客户端不会发送新字段，新客户端对旧服务端发送新字段会被拒；因此新增可选入参需在服务端 minor 版本先发布后再由客户端启用。
- 工具名一旦发布不复用；废弃工具在 `tools/list` 中保留并标注 `deprecated`，至少保留 2 个 minor 版本。
- 本文件与 `VAULT_SPEC.md`、`FEDERATION_AND_SYNC.md` 共同构成 M1 编码与契约单测的唯一依据（SSOT）；实现与规范冲突时以规范为准，修改规范须走 PR 评审并更新本表版本。

---

## 9. 变更记录

| 版本 | 日期 | 变更 |
| --- | --- | --- |
| 1.0.0-draft | 2026-12-21 | 首版 M0 冻结候选：stdio 传输、统一信封、错误/警告码、ETag 乐观锁、幂等键、Token 估算与裁剪优先级、8 个工具完整入参 Schema 与返回结构、零明文红线与契约测试清单 |
