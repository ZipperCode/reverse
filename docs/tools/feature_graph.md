# feature_graph

Static cross-module business-feature graph builder and bounded causal flow tracer. Connects UI/renderer functions, Electron `contextBridge` and IPC channels, HTTP/WebSocket endpoints, routes, local persistence touchpoints, and Android components/JNI bindings into persistent graphs under `.reverse/blueprint/graphs/`, with explicit tracking of unresolved dynamic call sites.

## Source
- Graph engine: `packages/coding-agent/src/reverse-workspace/feature-graph.ts`
- Tool wrapper: `packages/coding-agent/src/tools/feature-graph.ts`
- Model-facing prompt: `packages/coding-agent/src/prompts/tools/feature-graph.md`

## Inputs

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `action` | `string` | Yes | `"build_js"`, `"build_android"`, `"trace"`, `"show"`, or `"list"`. |
| `workspace_path` | `string` | No | Workspace directory relative to project root (default `".reverse"`). |
| `graph_id` | `string` | For `trace`/`show` | Stable slug identifying the saved graph. |
| `path` | `string` | For `build_*` | Target directory, source file, `.asar`/`.zip` archive, or Android JSON inventory. |
| `include_node_modules` | `boolean` | No | Include `node_modules` when running `build_js` (default `false`). |
| `max_files` | `number` | No | Max files analyzed during `build_*` (default `300`, max `2000`). |
| `seeds` | `string[]` | For `trace` | Substring queries matched against node `id`, `label`, and `file`. |
| `direction` | `string` | No | `"downstream"`, `"upstream"`, or `"both"` (default `"both"`). |
| `max_depth` | `number` | No | Max BFS hops (default `6`, max `20`). |
| `max_nodes` | `number` | No | Max nodes visited (default `80`, max `500`). |
| `feature` | `string` | No | Business feature slug tagged on recorded `EvidenceStore` facts. |
| `record_evidence` | `boolean` | No | Record a `static_candidate` fact in `EvidenceStore` (default `false`). |
| `bind_item_id` | `string` | No | Optional `replication_ledger` item ID to attach the graph/trace artifact and fact to. |
| `case_kind` | `string` | No | Scenario kind for `bind_item_id` (default `"happy_path"`). |

## Approval Tiers
- `show`, `list`, read-only `trace`: `"read"`
- `build_js`, `build_android`, or `trace` with `record_evidence` / `bind_item_id`: `"write"`
