---
schema_version: 1
id: ADR-0002
type: decision
title: 采用 Rust 单二进制、多仓联邦与标准 Git 可插拔同步底座
status: active
project: one-mind
created_at: 2026-12-21T09:51:50Z
updated_at: 2026-12-21T09:51:50Z
revision: 1
author: dick
author_model: claude-opus-4-6
tags: [architecture, rust, sync, federation]
decided_at: 2026-12-21T09:51:50Z
deciders: [dick]
decision: 采用 Rust Workspace 产出单二进制 onemind，支持多仓联邦治理，同步层抽象为 SyncBackend，V1 默认标准 Git 协议实现。
context: 需要在 Claude / Gemini / GPT / Codex 之间无缝续跑，且要求轻快、离线优先、可自托管。
consequences: 不绑定特定托管厂商 API，兼容 GitHub/Forgejo/Gitea/GitLab/本地裸仓。
alternatives:
  - option: 绑定 GitHub API
    why_rejected: 厂商锁定，无法平滑迁移到自托管 Git 服务。
supersedes: [ADR-0001]
---

## Context

取代 [[ADR-0001]]，详见 [[know-federated-vault-design]]。
