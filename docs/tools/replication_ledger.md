# replication_ledger

Structured replication-evidence ledger and blueprint exporter. Organizes reverse-engineering evidence into an auditable specification covering UI surfaces, business feature flows, interface/protocol contracts, and persistence/storage effects so a third-party implementer can faithfully replicate official software behavior without guessing.

## Source
- Entry: `packages/coding-agent/src/tools/replication-ledger.ts`
- Model-facing prompt: `packages/coding-agent/src/prompts/tools/replication-ledger.md`
- Core engine: `packages/coding-agent/src/reverse-workspace/blueprint.ts`

## Inputs

| Field | Type | Required | Description |
| --- | --- | --- | --- |
| `action` | `string` | Yes | Action: `"upsert"`, `"bind"`, `"review"`, `"derive"`, `"evaluate"`, `"show"`, `"export"`. |
| `workspace_path` | `string` | No | Workspace directory relative to project root (default `".reverse"`). |
| `output_dir` | `string` | No | Optional custom output directory relative to project root for `export`. |
| `workflow_id` | `string` | No | Optional workflow ID to associate metadata or derive acceptance criteria. |
| `goal` | `string` | No | Overall replication evidence goal (for `upsert`). |
| `target_name` | `string` | No | Official software name (for `upsert`). |
| `target_path` | `string` | No | Official software path or URL (for `upsert`). |
| `target_version` | `string` | No | Official software version (for `upsert`). |
| `target_sha256` | `string` | No | Official target SHA-256 hash (for `upsert`). |
| `items` | `object[]` | No* | Specification items (`feature`, `layer`, `target`, `title`, optional `required_cases`, `min_assurance`, `required_artifacts`, `description`, `source_node`). Required for `upsert`. |
| `item_id` | `string` | No* | Target spec item ID (`spec_<16hex>`). Required for `bind` and `review`. |
| `case_kind` | `string` | No* | Evidence case: `"happy_path"`, `"error_or_deny"`, `"edge_or_empty"`, `"state_transition"`. Required for `bind`. |
| `evidence_ids` | `string[]` | No | Verified `EvidenceStore` record IDs to attach (validated against ledger). |
| `artifact_paths` | `string[]` | No | Project-relative artifact file paths to attach (validated on disk). |
| `artifacts` | `object[]` | No | Typed artifact attachments (`path`, optional `kind`, `note`). |
| `notes` | `string` | No | Short explanation of how the bound evidence proves the scenario. |
| `decision` | `string` | No* | Scope decision (`"in_scope"`, `"out_of_scope"`, `"deferred"`). Required for `review`. |
| `reason` | `string` | No | Rationale for scope decision. |
| `input_path` | `string` | No | Optional project-relative JSON inventory file for `derive`. |
| `feature` | `string` | No | Feature filter for `show`. |
| `layer` | `string` | No | Layer filter (`ui_surface`, `feature_flow`, `interface_contract`, `persistence_effect`) for `show`. |
| `status` | `string` | No | Evaluation status filter for `show`. |

## Actions
- **upsert**: Registers or updates specification items in `<workspace>/blueprint/ledger.json` with deterministic `spec_<16hex>` IDs.
- **bind**: Validates and links `EvidenceStore` IDs and on-disk artifact files to a specification item's scenario.
- **review**: Excludes or defers items (`out_of_scope` / `deferred`) with an explicit reason so readiness ratios reflect real scope.
- **derive**: Bootstraps specification items from `EvidenceStore`, optional workflow acceptance criteria, and optional JSON inventory files without overwriting existing entries.
- **evaluate**: Runs `resolveEvidenceLedgerValidity` across all bound evidence and reports per-layer/per-feature readiness, invalidated/refuted bindings, unmet assurance tiers, missing cases, and missing artifacts.
- **show**: Lists and filters ledger entries with current status.
- **export**: Writes a self-contained blueprint bundle (`BLUEPRINT.md`, `manifest.json`, `ledger.json`, `features/*.md`, `ui/surfaces.json`, `interfaces/endpoints.json`, `persistence/storage.json`, and safe copies of small artifacts).

## Approval Tiers
- `show`, `evaluate`: `"read"`
- `upsert`, `bind`, `review`, `derive`, `export`: `"write"`
