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
tags: [one-mind, m1]
north_star: 让任意模型、任意设备、任意成员在 3 秒内接续同一份项目记忆与目标。
owner: dick
milestones:
  - id: M0
    title: 协议契约与架构冻结
    status: done
    due: 2026-12-21
  - id: M1
    title: Rust 单二进制地基与跨模型续跑 MVP
    status: active
    due: 2026-12-28
non_goals:
  - 不做跨设备远程唤醒与 RPC 调度（留给 A2A-Link）
  - 不把原始全量对话写入主 Git 仓
constraints:
  - 单二进制、冷启动 < 50ms、万级检索 < 20ms、离线优先
---

## 背景

详见 [[ADR-0002]] 与 [[know-federated-vault-design]]。
