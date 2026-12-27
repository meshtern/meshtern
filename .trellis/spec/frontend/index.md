# Frontend development guidelines

Start with [DESIGN.md](../../../DESIGN.md) and the target app. The Web console uses React, Windows uses native NSH, OpenWrt uses LuCI and Android uses Jetpack Compose. Each has its own controls and lifecycle.

| Guide | Use it to decide | Status |
| --- | --- | --- |
| [Directory structure](./directory-structure.md) | Which app, page, primitive or service owns a change | Active |
| [Component guidelines](./component-guidelines.md) | How to reuse controls, typography, colors and accessible overlays | Active |
| [Hook guidelines](./hook-guidelines.md) | How to read context, fetch series and clean up effects | Active |
| [State management](./state-management.md) | Where sessions, inventory, drafts, reviews and preferences live | Active |
| [Quality guidelines](./quality-guidelines.md) | How to verify CSP, interaction, translations and both delivery modes | Active |
| [Type safety](./type-safety.md) | How to type API contracts, components and message keys | Active |

## Before editing

Trace the existing screen through its data source, permissions and translations. Check the [cross-layer guide](../guides/cross-layer-thinking-guide.md) when a field or action also changes Rust.

## Before handoff

Check the affected flows in both languages, light and dark themes, keyboard navigation and narrow layouts. Run the [app-specific checks](./quality-guidelines.md) and report what ran on each target.
