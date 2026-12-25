# One-Mind

**One-Mind** is a lightweight, single-binary Rust middleware that turns Obsidian-compatible Markdown Vaults into a federated, cross-model, offline-first cognitive memory, SOPS+age secret broker, cold-archive, and cross-device project-resumption layer for AI agents and human teams.

## Goals & Positioning

- **Vault-first, Human-readable Truth**: Standard Markdown + YAML Frontmatter + `[[Wikilinks]]`, directly editable in Obsidian.
- **Federated Governance**: Mount multiple independent vaults (`personal`, `team`, `project`) behind one unified `onemind mcp` entrypoint, with deterministic write routing, directory-level scopes (`private/**` hard-denied), and priority arbitration (`project > team > personal`).
- **3-Second Cross-Model Resume**: Switch across Claude, Gemini, GPT, Codex, or machines with token-budgeted `mind_resume`, automatic temporal supersession (outdated ADRs filtered), and ETag optimistic locking.
- **Pure-Local Hybrid Vector + FTS5 + Graph Search (M3)**: Embedded int8-quantized local semantic embeddings (`doc_vectors` inside `.onemind/index.db`) combined with SQLite FTS5 and 1-hop `[[Wikilinks]]` via **Reciprocal Rank Fusion (RRF)** — zero external vector DB, Python, Docker, or cloud API dependencies, rebuildable anytime.
- **S3 / Cloudflare R2 Cold Data Archiving (M3)**: Lightweight AWS Signature V4 (`PUT`/`GET`/`HEAD`/`ListObjectsV2`) cold-storage adapter (`local` | `s3` | `r2`) with mandatory fail-closed SHA-256 verification, session `transcript_ref` backfill, offline-first local fallback, and zero plaintext credentials in `onemind.toml` or Git.
- **Decoupled A2A-Link Ecosystem Bridge (M3)**: Transport-agnostic cross-device handoff pointer packets (`onemind a2a handoff` / `receive`) with optional `a2a-node` CLI bridging, plus fail-closed Ed25519/JCS `BoundedPreAuthorization` / `ApprovalRecord` gating and hash-chained desensitized audit logging for sensitive `onemind run --secret` executions.
- **Pluggable Standard Sync**: `SyncBackend` trait with a standard-Git `GitBackend` (compatible with GitHub, Forgejo, Gitea, GitLab, and bare SSH repos — zero vendor API lock-in), sharded commits, `pull --rebase`, and `conflict/<actor>-<ts>` isolation.
- **Fast & Offline-First**: Single binary `onemind` (`< 25 MiB`), bundled SQLite FTS5 + local vector + Wikilinks graph (`.onemind/index.db`), cold start `< 50ms`, 10k-doc FTS5 search `< 20ms`.

## Non-Goals & Boundary with A2A-Link

- One-Mind is the **persistent state & knowledge layer** (the shared whiteboard & archive) and runs 100% standalone without `a2a-node`.
- Cross-device blind-relay transport, remote task wakeups, and RPC orchestration belong to **A2A-Link**, bridged cleanly via compact location pointers and cryptographic approval credentials.
- Raw full-length chat transcripts are never committed into the main Git vault (only structured summaries + verified `transcript_ref` pointers).
- Mobile LiveSync / CouchDB sync adaptation is intentionally deferred; the `SyncBackend` extension point remains preserved.

## Workspace Architecture

| Crate | Responsibility |
| --- | --- |
| `mind-core` | Pure domain logic (zero IO/DB/git/crypto/net): Frontmatter/Schema validation, ETag, `onemind.toml` config (`[embedding]`, `[archive]`, `[a2a]`), pluggable `Embedder` trait & pure-Rust `LocalSemanticEmbedder`, A2A pointer & audit models, write routing, scope evaluation, temporal supersession, plaintext secret guard, CODEOWNERS & PR proposal governance, deterministic session consolidator, token estimator & resume packer. |
| `mind-index` | Derived SQLite FTS5 + Frontmatter + `[[Wikilinks]]` graph + int8 `doc_vectors` index (`.onemind/index.db`), RRF hybrid ranking (`fts` / `graph` / `vector` / `hybrid`), pagination cursors, full rebuild, and `notify` incremental watcher. |
| `mind-sync` | `SyncBackend` trait, standard `GitBackend` (sharded commits, pre-commit secret guard, rebase, conflict isolation, proposal branches), `NoneBackend`, and `ArchiveBackend` (`LocalArchiveBackend` + pure-Rust AWS SigV4 `S3ArchiveBackend` for AWS S3 / Cloudflare R2 / MinIO). |
| `mind-secret` | Native Rust `SOPS + age` (AES-256-GCM + X25519) encrypted secret zone, zero-exposure metadata (`mind_secret_list`), and `SecretBroker` (`onemind run --secret ...` with streaming stdout/stderr redaction). |
| `mind-a2a` | Decoupled A2A-Link bridge: RFC 8785 JCS + Ed25519 cryptographic verification for `BoundedPreAuthorization` (`a2a-m2/v0.2`) and `ApprovalRecord`, tamper-evident hash-chained desensitized audit ledger, and optional `a2a-node` CLI runner. |
| `mind-cli` | Sole composition root & single binary `onemind`: CLI subcommands (`init`, `mount`, `status`, `sync`, `resume`, `search`, `secret`, `run`, `goal`, `consolidate`, `archive`, `a2a`) and stdio MCP server (`onemind mcp`). |

## Specifications (SSOT)

- [`spec/VAULT_SPEC.md`](spec/VAULT_SPEC.md)
- [`spec/FEDERATION_AND_SYNC.md`](spec/FEDERATION_AND_SYNC.md)
- [`spec/MCP_CONTRACT.md`](spec/MCP_CONTRACT.md)

## Quick Start

```bash
# Build release binary
cargo build --release --bin onemind

# Initialize a vault
onemind init ./my-vault --name personal --kind personal --config ./onemind.toml

# Check status & sync
onemind status --config ./onemind.toml
onemind sync --config ./onemind.toml

# Search across mounted vaults (fts | graph | vector | hybrid RRF)
onemind search "architecture" --mode fts --config ./onemind.toml
onemind search "冷热分离的对象存储备份方案" --mode hybrid --config ./onemind.toml
onemind search "zero exposure credential redaction" --mode vector --config ./onemind.toml

# Resume a project within token budget
onemind resume one-mind --max-tokens 4000 --config ./onemind.toml

# Start stdio MCP Server (8 frozen tools, backward compatible)
onemind mcp --config ./onemind.toml

# Initialize SOPS + age encrypted secret zone & run zero-exposure Secret Broker
onemind secret init --vault team --generate-key ~/.config/onemind/age/keys.txt --install-hook
onemind secret set --vault team api-key --purpose "Team API key" --from-env API_TOKEN
onemind secret grant --vault team --recipient age1... --secret api-key
onemind secret revoke --vault team --recipient age1... --secret api-key --rotate
onemind run --secret secret://team/api-key -- ./scripts/call-api.sh

# Cold archive large raw transcripts to S3 / Cloudflare R2 (credentials via env or Secret Broker handle)
onemind archive put ./raw-transcript.jsonl --project one-mind --vault team --session-path sessions/2026-12/xxx.md
onemind archive list --prefix transcripts/
onemind archive verify --vault team --session-path sessions/2026-12/xxx.md
onemind archive get --vault team --session-path sessions/2026-12/xxx.md --out ./restored.jsonl

# A2A-Link Workflow A: cross-device compact pointer handoff & seamless receive
onemind a2a handoff one-mind --out ./pointer.json
# Optional live a2a-node bridge:
onemind a2a handoff one-mind --via-a2a-node --capability cap-org-a-harness-a --resource a2a://org-a.local/onemind
# On Node B:
onemind a2a receive --file ./pointer.json --strict-commit

# A2A-Link Workflow B: high-sensitivity secret approval gate + verifiable audit chain
onemind run --secret secret://team/prod-db \
  --require-a2a-approval \
  --a2a-approval ./preauth.json \
  --a2a-trusted-keys ./trusted-keys.json \
  --a2a-audit-log ~/.onemind/a2a-audit.jsonl \
  -- ./scripts/migrate.sh
onemind a2a audit --verify --audit-log ~/.onemind/a2a-audit.jsonl

# Consolidate fragmented sessions into reviewable Obsidian knowledge drafts
onemind consolidate --since 7d --config ./onemind.toml
```

## M3 Configuration Sections (`onemind.toml`)

All M3 sections are optional and 100% backward compatible with M1/M2 `onemind.toml` files:

```toml
[embedding]
provider = "local"               # "local" (built-in zero-dep) | "disabled" | "external"
dimensions = 256                 # 32..=2048
model = "onemind-local-v1"
rrf_k = 60                       # RRF fusion constant

[archive]
default_store = "r2"             # "local" | "s3" | "r2"
local_dir = "~/.onemind/archive"
endpoint = "https://<account>.r2.cloudflarestorage.com"
region = "auto"                  # "auto" for R2, "us-east-1" for AWS S3
bucket = "onemind-cold"
prefix = "transcripts/"
path_style = true
access_key_env = "ONEMIND_ARCHIVE_ACCESS_KEY_ID"       # env var name only (never plaintext!)
secret_key_env = "ONEMIND_ARCHIVE_SECRET_ACCESS_KEY"   # env var name only (never plaintext!)
secret_handle = "secret://team/r2-archive"             # optional SOPS+age Secret Broker handle

[a2a]
a2a_node_bin = "a2a-node"
state_dir = "~/.a2a-link"
require_approval_for = ["secret://team/prod-*"]
trusted_keys_file = "~/.config/onemind/a2a-trusted-keys.json"
audit_log_path = "~/.onemind/a2a-audit.jsonl"
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
