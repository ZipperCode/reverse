Static cross-module business-feature graph builder and bounded causal flow tracer for `reverse`. Maps modules, functions, Electron `contextBridge` / IPC channels, HTTP/WebSocket endpoints, client/server routes, persistence touchpoints (`localStorage`/`sessionStorage`/`indexedDB`/`fs`/SQLite/SharedPreferences), and Android components/JNI bindings, then traces end-to-end feature call chains.

Actions:
- `build_js`: Builds and saves a feature graph into `.reverse/blueprint/graphs/<graph_id>.json` from a JS/TS/Electron directory, single file, or `.asar`/`.zip` archive. Explicitly records non-literal dynamic calls (`fetch(urlVar)`, `ipcRenderer.invoke(chVar)`) in `unresolved[]` for runtime verification.
- `build_android`: Builds and saves a feature graph from a decompiled Android directory (`AndroidManifest.xml`, `.java`, `.kt`, `.smali`) or an `android_package_inspect` JSON inventory file.
- `trace`: Runs bounded BFS (`downstream`, `upstream`, or `both`) from `seeds` (symbol, endpoint, IPC channel, or route substrings) to return causal paths, touched contracts (endpoints, IPC, routes, persistence, components, native symbols), and unresolved dynamic sites in the reached subgraph.
- `show`: Displays summary statistics and sample surfaces for a saved `graph_id`.
- `list`: Lists all saved feature graphs in the workspace.

Note: Static graph edges are `static_candidate` evidence. Pair traced flows with dynamic capture (`ui_surface_capture`, `browser_reverse_session`, `protocol_replay`, `frida_session`) before marking `replication_ledger` items `complete`.

<examples>
```
// 1. Build graph from an extracted Electron app directory or app.asar
feature_graph(action: "build_js", path: "./extracted/app.asar", graph_id: "desktop-app")

// 2. Trace end-to-end flow for the login feature and bind to replication_ledger
feature_graph(action: "trace", graph_id: "desktop-app", seeds: ["submitLogin", "auth:login"], direction: "both", feature: "auth.login", bind_item_id: "spec_...")

// 3. Build graph from decompiled Android sources
feature_graph(action: "build_android", path: "./decompiled_apk", graph_id: "android-app")
```
</examples>
