# protocol_sequence

Offline length-prefixed protocol frame reassembly, frame building, and explicit session state-machine validation without network I/O or code execution.

## Source
- Tool implementation: `packages/coding-agent/src/tools/protocol-sequence.ts`

## Inputs

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `action` | `string` | Yes | `"reassemble"`, `"build"`, or `"validate"`. |
| `framing` | `object` | For `reassemble`/`build` (optional for `validate`) | `{ header_bytes, length_field: { offset, type }, length_kind?, type_field?, max_frame_bytes? }`. |
| `chunks` | `object[]` | For `reassemble` (or `chunks_path`) | `[{ data_hex, session_id?, direction?, reset? }]`. |
| `chunks_path` | `string` | Alternative to `chunks` | Local JSON array matching `chunks`. |
| `payloads` | `object[]` | For `build` | `[{ payload_hex, header_hex?, session_id?, direction? }]`. |
| `messages` | `object[]` | For `validate` (or `framing` + `chunks`) | `[{ message_type?, session_id?, direction?, reset? }]`. |
| `model` | `object` | For `validate` | `{ initial_state, transitions: [{ from, message_type, to, direction? }], terminal_states? }`. |
| `export_artifact` | `boolean` | No | Save full bytes and provenance report to a private artifact (`0600`, max 8 MiB). |
| `max_output_bytes` | `number` | No | Output cap in bytes (`>= 1024`, default 256 KiB, max 4 MiB). |

## Approval Tiers
- `reassemble`, `build`, `validate`: `"read"` (writes private artifact only when `build` or `export_artifact` is requested).
