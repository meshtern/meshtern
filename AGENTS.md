<!-- TRELLIS:START -->
# Trellis Instructions

These instructions are for AI assistants working in this project.

This project is managed by Trellis. The working knowledge you need lives under `.trellis/`:

- `.trellis/workflow.md` — development phases, when to create tasks, skill routing
- `.trellis/spec/` — package- and layer-scoped coding guidelines (read before writing code in a given layer)
- `.trellis/workspace/` — per-developer journals and session traces
- `.trellis/tasks/` — active and archived tasks (PRDs, research, jsonl context)

If a Trellis command is available on your platform (e.g. `/trellis:finish-work`, `/trellis:continue`), prefer it over manual steps. Not every platform exposes every command.

If you're using Codex or another agent-capable tool, additional project-scoped helpers may live in:
- `.agents/skills/` — reusable Trellis skills
- `.codex/agents/` — optional custom subagents

Managed by Trellis. Edits outside this block are preserved; edits inside may be overwritten by a future `trellis update`.

<!-- TRELLIS:END -->

## VPN 项目工作方式

- 问答、只读检查和小改动直接处理，按需验证后结束。跳过 Trellis 建任务、规划、归档和日志流程。
- 涉及多文件或架构的大改动先读代码，列出目标、文件、预计行数和验证方法。只确认这一次，获批后再建任务、记录方案并实施。续接时沿用已确认的范围，只有实质变更才重新确认。
- 版本归类与验收节奏：用户提出新问题、缺陷或需求时无需指定版本号，由 AI 按“单版本主题聚焦、小步快跑”原则自动规划排入合适里程碑并同步维护 `docs/roadmap.md`。开发阶段按功能拆分为独立提交并由 L1/L2 自动化测试（静态检查、单元测试、仿真与构建冒烟）兜底，不在单个小项完成后频繁打扰用户实测，统一在当前版本里程碑全部合流后交付一次性 L3 真机验收清单。
- 多模型默认分工与并行编排：问答、只读检查、小改动、需求规划、契约定义、拆单、审 Diff、原子提交与盲审分诊由当前总控会话完成；涉及功能批次开发、多文件重构与批量编码实现时，默认通过 T3 Code `delegate_task` 委派给 **Codex（GPT，默认标准档位 `serviceTier: "default"`）** 执行（总控写清中性任务与验证标准，复核 Diff 与门禁后再提交，不直接代写大段业务代码；仅在 Codex 不可用或用户明确要求时由当前会话直接编码）。横向解耦模块或同一契约下的多端开发遵循[并行编排规范](.trellis/spec/guides/parallel-orchestration.md)，采用 **Wave 0 契约先行 → Wave 1 2–4 路 `isolation: "worktree"` 隔离并行 → Wave 2 总控合流与全量门禁**，严守热点文件防冲突红线；强前后依赖或单点小改保持串行。用户明确指定 Orca、Alma 或其他协作工具时只使用指定工具；仅在明确要求 Trellis Channel 时启用它。
- 所有参与者遵循[评审与封板规范](.trellis/spec/guides/review-governance.md)。先跑 `tools/preflight.py`，统一按 P0/P1/P2 分级。由一名总控核实并分诊，仅派发置信度 `>= 80` 的 P0/P1，写成简短、中性的工程任务。里程碑限全量盲审和增量验收两轮（大版本阶段 1 支持按领域 2 路并行零上下文盲审，仍计一轮），重大版本可手动加一次仅 P0 阻断的终审。
- 仅在委托 Neon 评审或复审时，等本轮实现与验证全部结束后再新开独立会话。每次从零开始，只提供当前待审代码、客观需求、验收范围和复现入口。禁止继承、转述或附带此前对话、旧评审、问题清单、整改过程、预期结论或其他引导性材料。要求评审者独立检查当前交付物，不查阅历史会话、任务日志或既往评审材料。此规则不适用于开发、讨论等非评审协作。
- 本项目 Rust 构建和检查使用 [huacnlee/cargo](https://github.com/huacnlee/cargo)。P0 在 WSL2 内运行 `bash docs/archive/p0/run.sh`，脚本将指定版本放在 `${MESHTERN_CACHE:-$HOME/.cache/meshtern-p0}/huacnlee/cargo`。
- Git commit 标题和正文使用英文，遵循 Conventional Commits。标题采用 `type(scope): imperative summary`，例如 `fix(relay): pace handshakes on busy links`。范围清晰时可省略 scope。标题简短，复杂改动在正文说明原因和验证结果。按功能保留独立提交，禁止压缩历史。
- 验证完成后报告结果。仅按用户明确要求提交、推送、归档或记录日志。以上规则适用于所有项目技能及钩子。
