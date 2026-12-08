# algorithm_verify

Finite-vector differential verification comparing an oracle executable against a candidate executable over explicit stdin byte vectors and reproducibility context.

## Source
- Tool implementation: `packages/coding-agent/src/tools/algorithm-verify.ts`

## Inputs

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `action` | `string` | No | `"verify"` (default). |
| `oracle` | `object` | Yes | `{ argv: string[], artifact_paths?: string[] }`. |
| `candidate` | `object` | Yes | `{ argv: string[], artifact_paths?: string[] }`. |
| `vectors` | `object[]` | Yes | 1..100 vectors `[{ id, split: "exploration" \| "holdout", input_hex, context? }]`. |
| `context` | `Record<string, string>` | Yes | Reproducibility assumptions passed identically via `REVERSE_VERIFY_CONTEXT`. |
| `cwd` | `string` | No | Execution directory within the project (default project root). |
| `env` | `Record<string, string>` | No | Explicit environment additions (inherited credentials are not forwarded). |
| `timeout_ms` | `number` | No | Per-process timeout in ms (`10..30000`, default `5000`). |
| `total_timeout_ms` | `number` | No | Execution-loop timeout in ms (`10..120000`, default `60000`). |
| `max_output_bytes` | `number` | No | Per-stream capture limit (`1..1048576`, default `65536`). |
| `workflow_id` | `string` | No | Active workflow ID for report binding. |
| `step_id` | `string` | No | Active step ID for report binding. |
| `run_id` | `string` | No | Active run ID for report binding. |
| `workspace_path` | `string` | No | Workspace directory relative to project root. |
| `output_path` | `string` | No | Unique report path within the active analysis run. |

## Approval Tiers
- `verify`: `"exec"` (executes local programs and writes verification reports).
