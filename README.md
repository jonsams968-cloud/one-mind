# One-Mind

**One-Mind** is a lightweight, single-binary Rust middleware that turns Obsidian-compatible Markdown Vaults into a federated, cross-model, offline-first cognitive memory and project-resumption layer for AI agents and human teams.

## Goals & Positioning

- **Vault-first, Human-readable Truth**: Standard Markdown + YAML Frontmatter + `[[Wikilinks]]`, directly editable in Obsidian.
- **Federated Governance**: Mount multiple independent vaults (`personal`, `team`, `project`) behind one unified `onemind mcp` entrypoint, with deterministic write routing, directory-level scopes (`private/**` hard-denied), and priority arbitration (`project > team > personal`).
- **3-Second Cross-Model Resume**: Switch across Claude, Gemini, GPT, Codex, or machines with token-budgeted `mind_resume`, automatic temporal supersession (outdated ADRs filtered), and ETag optimistic locking.
- **Pluggable Standard Sync**: `SyncBackend` trait with a standard-Git `GitBackend` (compatible with GitHub, Forgejo, Gitea, GitLab, and bare SSH repos — zero vendor API lock-in), sharded commits, `pull --rebase`, and `conflict/<actor>-<ts>` isolation.
- **Fast & Offline-First**: Single binary `onemind`, bundled SQLite FTS5 + Wikilinks graph (`.onemind/index.db`, rebuildable anytime), cold start `< 50ms`, 10k-doc search `< 20ms`.

## Non-Goals & Boundary with A2A-Link

- One-Mind is the **persistent state & knowledge layer** (the shared whiteboard & archive).
- Cross-device remote task wakeups and RPC orchestration belong to **A2A-Link**, not One-Mind.
- Raw full-length chat transcripts are never committed into the main Git vault (only structured summaries + `transcript_ref` pointers).

## Workspace Architecture

| Crate | Responsibility |
| --- | --- |
| `mind-core` | Pure domain logic (zero IO): Frontmatter/Schema validation, ETag, `onemind.toml` config, write routing, scope evaluation, temporal supersession, plaintext secret guard, CODEOWNERS & PR proposal governance, deterministic session consolidator, token estimator & resume packer. |
| `mind-index` | Derived SQLite FTS5 + Frontmatter + `[[Wikilinks]]` graph index (`.onemind/index.db`), pagination cursors, full rebuild, and `notify` incremental watcher. |
| `mind-sync` | `SyncBackend` trait, standard `GitBackend` (sharded commits, pre-commit secret guard, rebase, conflict isolation, proposal branches), `NoneBackend`, and `ArchiveBackend` extension point. |
| `mind-secret` | Native Rust `SOPS + age` (AES-256-GCM + X25519) encrypted secret zone, zero-exposure metadata (`mind_secret_list`), and `SecretBroker` (`onemind run --secret ...` with streaming stdout/stderr redaction). |
| `mind-cli` | Single binary `onemind`: CLI subcommands (`init`, `mount`, `status`, `sync`, `resume`, `search`, `secret`, `run`, `goal`, `consolidate`) and stdio MCP server (`onemind mcp`). |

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

# Check status
onemind status --config ./onemind.toml

# Search across mounted vaults
onemind search "architecture" --config ./onemind.toml

# Resume a project within token budget
onemind resume one-mind --max-tokens 4000 --config ./onemind.toml

# Start stdio MCP Server
onemind mcp --config ./onemind.toml

# Initialize SOPS + age encrypted secret zone & run zero-exposure Secret Broker
onemind secret init --vault team --generate-key ~/.config/onemind/age/keys.txt --install-hook
onemind secret set --vault team api-key --purpose "Team API key" --from-env API_TOKEN
onemind secret grant --vault team --recipient age1... --secret api-key
onemind secret revoke --vault team --recipient age1... --secret api-key --rotate
onemind run --secret secret://team/api-key -- ./scripts/call-api.sh

# Consolidate fragmented sessions into reviewable Obsidian knowledge drafts
onemind consolidate --since 7d --config ./onemind.toml
```

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
