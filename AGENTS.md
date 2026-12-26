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
- 默认由当前会话完成开发和检查。用户明确指定 Orca、Alma 或其他协作工具时只使用指定工具。仅在明确要求 Trellis Channel 时启用它。
- 本项目 Rust 构建和检查使用 [huacnlee/cargo](https://github.com/huacnlee/cargo)。P0 在 WSL2 内运行 `bash p0/run.sh`，脚本将指定版本放在 `${MESHTERN_CACHE:-$HOME/.cache/meshtern-p0}/huacnlee/cargo`。
- Git commit 标题和正文使用英文，遵循 Conventional Commits。标题采用 `type(scope): imperative summary`，例如 `fix(relay): pace handshakes on busy links`。范围清晰时可省略 scope。标题简短，复杂改动在正文说明原因和验证结果。按功能保留独立提交，禁止压缩历史。
- 验证完成后报告结果。仅按用户明确要求提交、推送、归档或记录日志。以上规则适用于所有项目技能及钩子。
