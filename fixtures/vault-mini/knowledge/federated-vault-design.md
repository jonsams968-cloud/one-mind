---
schema_version: 1
id: know-federated-vault-design
type: knowledge
title: 联邦多仓治理设计要点
status: active
project: one-mind
created_at: 2026-12-21T09:55:00Z
updated_at: 2026-12-21T09:55:00Z
revision: 1
author: dick
author_model: claude-opus-4-6
tags: [federation, architecture]
slug: federated-vault-design
summary: 多仓物理隔离、统一 MCP 入口、project > team > personal 优先级裁决与 private/ 硬拒绝。
confidence: high
sources: [ADR-0002]
---

## 要点

- 物理分库、逻辑合一：个人库 / 团队库 / 项目库独立权限与 Git 仓库。
- 同 ID 冲突裁决优先级：`project (300) > team (200) > personal (100)`，落选副本进 `meta.shadowed`。
- 详情参见 [[ADR-0002]]。
