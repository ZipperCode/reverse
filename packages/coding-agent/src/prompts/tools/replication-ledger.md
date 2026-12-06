Structured replication-evidence ledger and blueprint exporter for `reverse`. Tracks everything an independent third-party implementation needs to faithfully replicate an official application — across four layers (`ui_surface`, `feature_flow`, `interface_contract`, `persistence_effect`) — without writing implementation code.

Actions:
- `upsert`: Register or update one or more `ReplicationSpecItem` entries in `.reverse/blueprint/ledger.json`, along with optional target metadata (`target_name`, `target_path`, `target_version`, `target_sha256`, `workflow_id`, `goal`).
- `bind`: Attach verified `EvidenceStore` record IDs (`evidence_ids`) and/or project-relative artifact files (`artifact_paths` / `artifacts`, such as screenshots, UI trees, HAR/ReplayCase captures, schemas, or algorithm test vectors) to a specific `case_kind` (`happy_path`, `error_or_deny`, `edge_or_empty`, `state_transition`). Rejects unknown evidence IDs, missing files, or paths escaping the project root.
- `review`: Mark an item `in_scope`, `out_of_scope`, or `deferred` with an explicit `reason`.
- `derive`: Bootstrap candidate specification items from existing `EvidenceStore` records, optional `workflow_id` acceptance criteria, and/or an inventory JSON file (`input_path`, such as `javascript_application` output). Existing items are preserved.
- `evaluate`: Compute evidence readiness and per-item status (`complete`, `partial`, `missing`, `invalidated`, `out_of_scope`, `deferred`) using `resolveEvidenceLedgerValidity`. Flags refuted/stale evidence, unmet `min_assurance`, missing `required_cases`, and missing `required_artifacts`.
- `show`: List and filter specification items by `feature`, `layer`, or `status`.
- `export`: Generate a self-contained `.reverse/blueprint/` directory containing `BLUEPRINT.md`, `manifest.json`, `ledger.json`, per-feature dossiers under `features/`, structured layer indexes (`ui/surfaces.json`, `interfaces/endpoints.json`, `persistence/storage.json`), and safe copies (<= 1 MiB) of referenced artifacts. All reports redact secrets.

<examples>
```
// 1. Register UI, business flow, interface, and storage expectations for a feature
replication_ledger(action: "upsert", target_name: "OfficialApp", target_version: "2.4.1", items: [
  { feature: "auth.login", layer: "ui_surface", target: "route:/login", title: "Login screen layout and error banner", required_cases: ["happy_path", "error_or_deny"], min_assurance: "dynamic_call_observation", required_artifacts: ["screenshot", "ui_tree"] },
  { feature: "auth.login", layer: "interface_contract", target: "POST /api/v1/login", title: "Login API request/response and signature header", required_cases: ["happy_path", "error_or_deny"], min_assurance: "algorithm_recovery", required_artifacts: ["har_or_replay", "test_vectors"] }
])

// 2. Bind verified EvidenceStore IDs and captured artifacts to a scenario
replication_ledger(action: "bind", item_id: "spec_...", case_kind: "happy_path", evidence_ids: ["ev_..."], artifacts: [{ path: "artifacts/login-screen.png", kind: "screenshot" }])

// 3. Evaluate completeness and identify remaining evidence gaps
replication_ledger(action: "evaluate")

// 4. Export self-contained replication blueprint package
replication_ledger(action: "export")
```
</examples>
