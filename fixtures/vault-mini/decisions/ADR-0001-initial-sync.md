---
schema_version: 1
id: ADR-0001
type: decision
title: 初期方案仅绑定单一 GitHub 仓库
status: superseded
project: one-mind
created_at: 2026-12-20T09:00:00Z
updated_at: 2026-12-21T09:51:50Z
revision: 2
author: dick
author_model: claude-opus-4-6
tags: [architecture, sync]
decided_at: 2026-12-20T09:00:00Z
deciders: [dick]
decision: 仅使用单一 GitHub 仓库并通过 GitHub API 同步所有记忆。
context: 初期想法，尚未引入联邦多仓与自托管诉求。
consequences: 存在厂商锁定且个人/团队权限混杂。
alternatives: []
supersedes: []
superseded_by: ADR-0002
superseded_at: 2026-12-21T09:51:50Z
---

## Context

初期构想已被 [[ADR-0002]] 取代。
