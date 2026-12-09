Capability-driven runtime dispatch and host environment capability query tool.

Inspects canonical reverse engineering capabilities (such as APK decompilation, native binary debugging, Android native library emulation, browser CDP dynamic inspection, WebSocket capture, JavaScript de-obfuscation, and network traffic interception) to check host readiness, resolve recommended native zero-prep tools, discover available fallbacks, and retrieve trusted setup commands.

Actions:
- `list`: Enumerate all canonical reverse engineering capabilities, their target scenarios, recommended native tools, external tool requirements, fallbacks, and trusted setup commands.
- `resolve`: Evaluate host system availability for all (or a specific) reverse engineering capabilities. Checks whether external tools are installed on PATH or configured in MCP (MCP services require both runtime prerequisites and explicit configuration/enablement in `mcp.json`; Node/Java alone never marks dynamic services ready), surfaces available fallbacks, and provides model-actionable setup commands.
- `get`: Inspect a specific reverse engineering capability in detail by canonical ID, returning its operational description, problem rationale, readiness status, external tool statuses, available fallbacks, trusted setup command, and post-installation invocation guidance.
- `install`: Install a trusted managed MCP service (`jshookmcp` or `zword-mcp`) with write approval, verify its MCP handshake, save the user/project configuration, and connect its tools in the current session. `jshookmcp` uses a managed local pinned package with `webcrack`, search profile, and vector search disabled (requires supported Node.js and npm). `zword-mcp` builds or reuses the Apache-2.0 Rust binary (`zword-mcp`) with a private `--store`, `--import-root` confinement, and `--tools compact` (requires Rust >= 1.98 when building from source). Other catalog installers retain their interactive confirmation flow.
- `status`: Inspect observable runtime evidence and lifecycle states (configured, connected, discovered, targetMatched, executed) for MCP services, plus session-recorded skill body read successes and failures. Optionally accepts `target` (e.g. URL, file path) to verify whether the server is actively bound to the expected target in the current session.

Workflow Guidance:
1. Prefer scoped capability queries (e.g. `reverse_capability(action: "resolve", capability: "<id>")`) for your specific target format or investigation goal rather than querying all capabilities unconditionally to bound output.
2. If an external tool is missing, prefer the `recommendedNativeTool` or selected-stage baseline when its explicit prerequisites are satisfied, or consult canonical fallbacks via `resolveCapabilityRecovery`.
3. If an external capability is needed, use the `setupCommand` (e.g. `reverse setup reverse apktool`) to guide the operator through interactive installation, then follow `postInstallInvocation`. When degraded to static fallbacks (such as static manifest or JNI export inspection), treat them as observation-only evidence that cannot substitute for dynamic execution or verified hardware/emulation environments.
4. For frontend debugging or deobfuscation requiring jshookmcp, call `reverse_capability(action: "install", service: "jshookmcp")` after the user authorizes installation. Then use the mounted jshook `search_tools` → `describe_tool` → `activate_tools` → `call_tool` flow. When tool activation hits budget limits, free unused tools with `deactivate_tools` before retrying rather than increasing limits. Let one controller own each browser target; retain native tools for independent static analysis.
5. Use `reverse_capability(action: "status")` to verify current-session evidence: distinguish whether an MCP service is merely configured vs connected vs has discovered tools vs is matched to your target vs has executed.
6. Resolve VMP stages independently: `symbolic_trace_analysis` (Triton), `vmp_dump_repair` (VMPDump), `native_function_lifting` (Mergen), and `vmp_legacy_devirtualization` (NoVmp). Installed trace analysis does not make dumping or native recovery ready. Load `skill://vmp-reverse` for inputs, platform boundaries and independent semantic verification.
7. For fast static binary decompilation, cross-references, or Apple/firmware container inspection with `zword-mcp`, call `reverse_capability(action: "install", service: "zword-mcp")` after user authorization. Use the compact direct tools (`find_string`, `find_function`, `decompile`, `read_decompilation`, `xrefs`) or `discover_tools` → `invoke_read_tool`, retaining returned `binary_id` and artifact IDs across calls.

<examples>
```
// 1. List all canonical capabilities in the catalog
reverse_capability(action: "list")

// 2. Resolve host system readiness for all capabilities
reverse_capability(action: "resolve")

// 3. Resolve host readiness for APK unpacking
reverse_capability(action: "resolve", capability: "apk_unpacking")
// 3b. Resolve host readiness for DEX patching
reverse_capability(action: "resolve", capability: "dex_patching")

// 3c. Resolve host readiness for APK artifact generation and signing
reverse_capability(action: "resolve", capability: "apk_artifact_generation")

// 4. Inspect detailed native debugger capability and post-install invocation
reverse_capability(action: "get", capability: "native_debugger")

// 5. Provision and connect jshookmcp (write approval; default active-profile user scope)
reverse_capability(action: "install", service: "jshookmcp")

// 5b. Provision and connect zword-mcp (write approval; default active-profile user scope)
reverse_capability(action: "install", service: "zword-mcp")

// 6. Inspect observable MCP service states and recorded skill loads
reverse_capability(action: "status")

// 7. Inspect status and verify active target binding for jshook
reverse_capability(action: "status", server: "jshook", target: "http://127.0.0.1:8080/test.html")
```
</examples>
