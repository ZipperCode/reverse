# ui_surface_capture

Structured visual and control-tree capture tool for software replication blueprints. Records screenshots, CSS design tokens, responsive layout outlines, interactive web states (menus, dialogs, tabs), native desktop Accessibility trees, and Android UIAutomator hierarchies into `.reverse/blueprint/ui/<surface_id>/`, with automatic `EvidenceStore` fact registration and optional `replication_ledger` binding.

## Source
- Entry: `packages/coding-agent/src/tools/ui-surface-capture.ts`
- Model-facing prompt: `packages/coding-agent/src/prompts/tools/ui-surface-capture.md`

## Inputs

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `action` | `string` | Yes | `"capture_web"`, `"capture_web_states"`, `"capture_desktop"`, or `"capture_android"`. |
| `surface_id` | `string` | Yes | Stable slug identifying the page, window, or screen (e.g. `"login-page"`). |
| `workspace_path` | `string` | No | Workspace directory relative to project root (default `".reverse"`). |
| `output_dir` | `string` | No | Custom output directory relative to project root. |
| `url` | `string` | No | Target `http(s)` URL for `capture_web` / `capture_web_states`. |
| `tab_name` | `string` | No | Browser tab name (default `"ui-capture"`). |
| `widths` | `number[]` | No | Responsive viewport widths in CSS pixels for `capture_web` (default `[1440, 390]`). |
| `height` | `number` | No | Viewport height in CSS pixels (default `900`). |
| `max_states` | `number` | No | Max interactive triggers expanded in `capture_web_states` (default `12`, max `30`). |
| `settle_ms` | `number` | No | Settle wait in milliseconds after resize or click (default `350`). |
| `app` | `string` | No | Desktop app name filter for `capture_desktop`. |
| `title` | `string` | No | Desktop window title filter for `capture_desktop`. |
| `window_id` | `string` | No | Explicit desktop window ID for `capture_desktop`. |
| `max_depth` | `number` | No | Accessibility tree depth for `capture_desktop` (default `8`). |
| `serial` | `string` | No | Explicit Android device serial for `capture_android`. |
| `feature` | `string` | No | Business feature slug tagged on the recorded `EvidenceStore` fact. |
| `record_evidence` | `boolean` | No | Whether to record a `dynamic_call_observation` fact in `EvidenceStore` (default `true`). |
| `bind_item_id` | `string` | No | Optional `replication_ledger` item ID to automatically bind the captured evidence and artifacts to. |
| `case_kind` | `string` | No | Scenario kind for `bind_item_id` (default `"happy_path"`). |
| `timeout_ms` | `number` | No | Capture timeout in ms (default `45000`). |

## Approval Tiers
- `capture_web`, `capture_desktop`, `capture_android`: `"write"`
- `capture_web_states`: `"exec"` (clicks interactive triggers on the target page)
