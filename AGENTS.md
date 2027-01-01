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

以下约定适用于 MeshTern 的所有参与者、项目技能和钩子。

### 任务与版本

- 问答、只读检查和小改动直接处理并按影响范围验证，跳过 Trellis 建任务、规划、归档和日志流程。
- 多文件或架构大改先读相关实现和规范，简述目标、文件、预计行数和验证方法。确认一次后再建 Trellis 任务并实施。范围内的技术选型、拆分、修复和复验由总控负责，续接和换执行者沿用原决定。
- 新问题和需求由总控按主题排入合适的里程碑，同步维护[路线图](docs/roadmap.md)。每版聚焦一个主题，按功能拆分交付。界面改动先读[设计契约](DESIGN.md)。

### 决策与沟通

- 用户决定产品取舍、重大架构和权限边界。仅当范围或风险实质变化、缺少无法自行取得的关键信息或需要额外授权时提问。合并同一决策的选项，说明推荐方案和影响，继续不受阻的工作。
- 默认三句话以内，结论先行。进度用一句话说明当前 Wave、结果和阻塞点。交付说明改动、验证结果和未覆盖项，细节按需展开。排期默认按版本号。
- 用户暂停时同时停止派工和在途执行。讨论或调整排期不恢复开发。涉及生产、发布、破坏性或不可逆操作须有明确授权。

### 分工与并行

总控负责需求、契约、拆单、审查差异、合流、门禁和评审分诊。按当前总控或用户指定模式分工。

| 模式 | 实现 | 独立盲审与复审 |
| --- | --- | --- |
| 单模型 · Codex 总控或用户指定纯 GPT | 总控可直接处理小改动和强串行契约，解耦模块和多端开发交给 Codex 并行 | 每轮新开独立 Codex 会话 |
| 双模型 · Neon / Gemini 总控 | 总控处理问答、检查、小改动与规划。功能批次、多文件重构和批量编码委派给 Codex | 每轮新开独立 Neon 会话 |

按[并行编排规范](.trellis/spec/guides/parallel-orchestration.md)执行。单点小改、强依赖和修改同一处的任务保持串行。

1. **Wave 0** 由总控冻结共享契约，划定互不重叠的文件白名单和热点文件归属。所有执行者核对同一基线。提交权限见下文。
2. **Wave 1** 通过 T3 Code `delegate_task` 派发 2–3 路 Codex，使用 `isolation: "worktree"` 和默认档位 `serviceTier: "default"`。执行者只改各自白名单内的文件并完成局部验证。
3. **Wave 2** 总控逐路审查差异，按依赖顺序整合，统一处理共享文件和构建产物，合流后跑全量 L1/L2 门禁。

用户指定 Orca、Alma 或其他协作工具时只使用指定工具。仅在明确要求时启用 Trellis Channel。需要高保真页面原型时，由 Codex 按详细设计要求调用原生生图工具。

### 构建与验证

- 默认先运行 `python3 tools/preflight.py`，Windows 用 `python3.13`。局部开发只跑相关检查，合流后统一执行完整 L1/L2，里程碑交付一次 L3 真机清单。用户明确跳过验证时将限制传给所有执行者，标明未验证，不据此放行。
- 非大版本默认做 **1 分钟短测**，千会话压测显式设置 `MESHTERN_SECONDS=60`。仅大版本验收或用户明确要求时安排长测，不沿用历史记录中的长测时长。
- Rust 构建和检查使用 [huacnlee/cargo](https://github.com/huacnlee/cargo)，入口为 `bash tools/cargo.sh`。P0 阶段在 WSL2 运行 `bash docs/archive/p0/run.sh`，指定版本位于 `${MESHTERN_CACHE:-$HOME/.cache/meshtern-p0}/huacnlee/cargo`。

### 里程碑评审

- 按[评审与封板规范](.trellis/spec/guides/review-governance.md)执行。第一轮全量盲审，第二轮只验收修复和相关回归。大版本第一轮可按领域分两路独立盲审，仍计一轮。重大版本可手动增加一次仅由 P0 阻断的终审。
- 每轮实现和验证完成后再开全新零上下文评审会话。不得复用实现者或上一轮评审会话。只提供当前代码或差异、客观需求、验收范围和复现入口。
- 不传递或查阅历史对话、任务日志、旧评审、问题清单、整改经过、预期结论或其他引导材料。评审隔离仅适用于独立盲审与复审。
- 由一名总控核实证据并按 P0/P1/P2 分诊。仅将置信度 `>= 80` 的 P0/P1 转成简短、中性的工程任务。P2 记录为已知问题或待办。

### Git 与授权

- 仅按用户明确要求提交、推送、归档或记录日志。方案获批、并行开发和测试通过均不授予这些权限。未授权提交时保留工作区改动。
- 获准提交后由总控按功能保留独立提交，禁止压缩历史。标题和正文使用英文 Conventional Commits。标题采用 `type(scope): imperative summary`，范围清晰时可省略 scope。复杂改动在正文说明原因和验证结果。
