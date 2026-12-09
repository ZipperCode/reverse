---
name: replication-blueprint
description: Orchestrates complete, evidence-backed software replication blueprinting without writing implementation code. Guides systematic collection of UI surfaces, business feature flows, interface/protocol contracts, algorithm test vectors, and persistence effects into replication_ledger and exports a self-contained blueprint bundle via reverse_workspace.
metadata:
  requiresOptional: jadx, apktool, adb, frida, radare2, ida, mitmproxy
---

# Replication Blueprint Orchestrator

`replication-blueprint` guides `reverse` when the goal is to produce a **complete, implementation-ready evidence package** so an independent third party can faithfully replicate official software behavior to the maximum extent — **producing verified evidence and specifications only, without writing replication code**.

Combine static inspection and runtime observation freely: both code-level truth (decompiled handlers, IPC channels, signing algorithms, SQLite schemas) and observable behavior (screenshots, UI trees, interactive states, live HTTP/WS captures, verified test vectors) belong in the evidence package, each tagged with its exact source and assurance tier.

---

## 1. Four-Layer Evidence Model

Every in-scope business feature is documented across four structured layers in `replication_ledger`:

| Layer | What Must Be Proven | Typical Evidence & Artifacts |
| :--- | :--- | :--- |
| `ui_surface` | What every page, dialog, drawer, menu, tab, empty state, and error banner looks like and contains | Screenshots across states/viewports, DOM/Accessibility/UIAutomator control trees, layout/design tokens, asset lists |
| `feature_flow` | How user actions traverse UI → handlers/state → IPC/service → side effects, including preconditions, state machines, and branch rules | Call chains, decompiled/source slices, runtime hook/event traces, state transition diffs |
| `interface_contract` | How every HTTP, WebSocket, IPC, RPC, JNI, or native API is called: exact URLs/channels, headers, auth/signing/encryption rules, request/response schemas, error codes, and multi-step call sequences | Imported HAR/mitm `ReplayCase`, `protocol_sequence` correlation edges, `websocket_observe` summaries, `format_inspect` `.ksy` schemas, `algorithm_verify` finite-vector proofs |
| `persistence_effect` | What the app reads/writes locally: SQLite tables, preferences, localStorage/IndexedDB, config/cache files, clipboard, or system side effects | `sqlite_inspect` schemas & sample rows, file/config path observations, before/after state snapshots |

---

## 2. Core Evidence Discipline

1. **Evidence Package Only**: Deliver verified facts, artifacts, structured ledger specs, and exported blueprints. Leave target binaries untouched and write implementation code only when the operator explicitly asks for it.
2. **Ground Every Claim in `EvidenceStore` + `replication_ledger`**: Record raw observations via `evidence(action: "add")` and experimental proofs via `evidence(action: "verify")`, then bind their `ev_*` IDs and artifact paths to the matching `ReplicationSpecItem` via `replication_ledger(action: "bind")`.
3. **Preserve Causal Topology**: Capture the official workflow order, preconditions, retries, and error handling faithfully. Mark any unobserved branch or unknown parameter as an explicit `evidence(action: "add", kind: "unknown")` entry so implementers see every gap honestly.
4. **Match Assurance to Risk**: Static observations satisfy `static_candidate`; live UI/traffic/hook observations satisfy `dynamic_call_observation`; signing/encryption/checksum rules require `algorithm_recovery` backed by multi-vector verification (`algorithm_verify` or lockstep replay).
5. **Redact Secrets**: Scrub real tokens, cookies, passwords, and private user values while preserving exact header names, field types, format patterns, and encoding rules.

---

## 3. Six-Stage Evidence Collection Workflow (B0–B5)

```text
[B0 Scope & Target Profile]
  -> [B1 UI Surface & Visual Capture]
  -> [B2 Feature Flow & State Machine Mapping]
  -> [B3 Interface & Protocol Capture]
  -> [B4 Core Algorithm & Rule Verification]
  -> [B5 Ledger Audit & Blueprint Export]
```

### B0. Scope & Target Profile
- Record the official software identity (`target_name`, `target_path`, `target_version`, `target_sha256`, platform/runtime) and explicit feature boundaries in `replication_ledger(action: "upsert")`.
- Run target-appropriate triage (`triage`, `javascript_application`, `android_package_inspect`, `runtime_analyze`) and bootstrap initial spec items via `replication_ledger(action: "derive")`.
- Mark out-of-scope or deferred items explicitly using `replication_ledger(action: "review")` with rationale.

### B1. UI Surface & Visual Capture (`ui_surface`)
- Capture every in-scope screen/route/window in its default state and interactive states (menus, dialogs, tabs, popovers, empty state, validation/error state) using `ui_surface_capture` (`capture_web`, `capture_web_states`, `capture_desktop`, `capture_android`), falling back to direct browser/computer/adb observation only when custom gestures are required.
- `ui_surface_capture` persists PNG screenshots, CSS design tokens (`tokens.json`), DOM/AX/UIAutomator trees (`layout.json` / `ui-tree.json`), and interactive state deltas (`states/states.json`) under `.reverse/blueprint/ui/<surface_id>/`, records `EvidenceStore` facts, and binds artifacts (`kind: "screenshot"`, `kind: "ui_tree"`) directly when `bind_item_id` is passed.

### B2. Feature Flow & State Machine Mapping (`feature_flow`, `persistence_effect`)
- Build a cross-module feature graph via `feature_graph(action: "build_js" | "build_android")` and run bounded causal tracing via `feature_graph(action: "trace", seeds: [...])` to map UI/renderer triggers → IPC channels → HTTP/WS endpoints → routes → local persistence (`localStorage`/`indexedDB`/`fs`/SQLite/`SharedPreferences`) → native/JNI bindings, and inspect `unresolved[]` for dynamic call sites that require runtime confirmation.
- Complement static graphs with targeted disassembly/decompilation (`dex_search`, `r2_inspect`, `ghidra_inspect`, `eval` `dsm` / `read` selectors) and dynamic execution (`frida`, `browser_reverse_session`, `app_experiment`, `sqlite_inspect`).
- Bind facts/conclusions to `feature_flow` and `persistence_effect` spec items across `happy_path`, `state_transition`, and `error_or_deny` (with `kind: "call_chain"` artifacts).

### B3. Interface & Protocol Capture (`interface_contract`)
- Collect all HTTP, WebSocket, IPC, JNI, and native bridge calls triggered by each feature.
- Use `app_experiment` (`network_import` / `network_compare` / `network_replay`), `protocol_sequence`, `websocket_observe`, and `format_inspect` (`.ksy`) to document exact request/response schemas, wire-order headers, pagination/cursor tokens, multi-step producer→consumer field dependencies, and error status codes.
- Bind evidence and captured `har_or_replay` / `schema` artifacts to each `interface_contract` item.

### B4. Core Algorithm & Rule Verification (`interface_contract`, `feature_flow`)
- When a feature depends on request signing, payload encryption, token derivation, or non-trivial local computation, recover the rule (`frida`, `unidbg`, `triton_analyze`, `native_recover`) and validate against multiple concrete inputs (normal, boundary, malformed) via `algorithm_verify`.
- Record explicit domain bounds and verified vector files (`kind: "test_vectors"`) so implementers can run identical test vectors on their reimplementation.

### B5. Ledger Audit & Blueprint Export
- Run `replication_ledger(action: "evaluate")` to verify evidence validity (`resolveEvidenceLedgerValidity`), check per-layer and per-feature readiness, and inspect `open_gaps`.
- Resolve refuted/stale bindings or missing cases before closing; record genuinely unreachable items as `unknown` in `evidence` or `deferred` via `replication_ledger(action: "review")`.
- Export the self-contained third-party handoff package via `replication_ledger(action: "export")` or `reverse_workspace(action: "blueprint")`.
- Verify `.reverse/blueprint/BLUEPRINT.md`, `manifest.json`, `ledger.json`, `features/*.md`, `ui/surfaces.json`, `interfaces/endpoints.json`, and `persistence/storage.json` accurately summarize every proven behavior and every remaining gap.

---

## 4. Related Skills

- `skill://reverse-lab`: General reverse-engineering orchestration and capability discovery.
- `skill://web-protocol-reverse`: Deep Web/CDP, JS/SourceMap, HAR, WebSocket, and auth/signing analysis.
- `skill://android-reverse`: APK/DEX/AXML, Frida/Unidbg, and Android component experiments.
- `skill://native-binary-reverse`: ELF/PE/Mach-O disassembly, decompilation, and native debugging.
- `skill://reverse-tool-guide`: Trusted installation and fallback ladder for optional engines.
