import type { AgentTool } from "@reverse/agent";

export const BUILTIN_TOOL_NAMES = [
	"read",
	"bash",
	"edit",
	"ast_grep",
	"ast_edit",
	"ask",
	"debug",
	"eval",
	"github",
	"gitlab",
	"glob",
	"grep",
	"find",
	"lsp",
	"checkpoint",
	"rewind",
	"context_notes",
	"new_context",
	"security_scan",
	"wasm_inspect",
	"r2_inspect",
	"dotnet_inspect",
	"ghidra_inspect",
	"droidasc",
	"android_package_inspect",
	"android_native_workflow",
	"app_experiment",
	"runtime_analyze",
	"dex_patch",
	"apk_artifact",
	"adb_observe",
	"frida",
	"frida_session",
	"websocket_observe",
	"windows_observe",
	"triage",
	"evidence",
	"javascript_application",
	"js_hook_preset",
	"browser_reverse_session",
	"sourcemap_inspect",
	"pcap_inspect",
	"sqlite_inspect",
	"firmware_inspect",
	"crashdump_inspect",
	"binary_metadata_inspect",
	"elf_inspect",
	"format_inspect",
	"protocol_sequence",
	"algorithm_verify",
	"capability_inspect",
	"evm_inspect",
	"binary_diff",
	"reverse_workflow",
	"reverse_runtime_session",
	"reverse_knowledge",
	"reverse_workspace",
	"replication_ledger",
	"ui_surface_capture",
	"feature_graph",
	"reverse_dynamic_evidence",
	"reverse_capability",
	"native_mcp_session",
	"unidbg",
	"triton_analyze",
	"vmp_dump",
	"native_devirtualize",
	"dex_unpack",
	"dex_repair",
	"instruction_trace",
	"dex_search",
	"deobfuscate",
	"native_recover",
	"task",
	"wait",
	"todo",
	"web_search",
	"write",
	"memory_edit",
	"retain",
	"recall",
	"reflect",
	"learn",
	"manage_skill",
] as const;

export type BuiltinToolName = (typeof BUILTIN_TOOL_NAMES)[number];

/** CLI help entry: summary and whether default settings activate the tool (`detected`: only when `detectedWhen` holds). */
export type BuiltinToolHelp =
	| { summary: string; defaultState: "on" | "off" }
	| { summary: string; defaultState: "detected"; detectedWhen: string };

/** Keyed by name so no tool ships without help; entry order is CLI help order (most-used first). */
export const BUILTIN_TOOL_HELP: Record<BuiltinToolName, BuiltinToolHelp> = {
	read: { summary: "Read files, directories, URLs, archives, and databases", defaultState: "on" },
	edit: { summary: "Edit files in place", defaultState: "on" },
	write: { summary: "Create or overwrite files", defaultState: "on" },
	bash: { summary: "Execute shell commands", defaultState: "on" },
	grep: { summary: "Search file contents by regex", defaultState: "on" },
	glob: { summary: "Find files by glob pattern", defaultState: "on" },
	find: {
		summary: "Find code by describing what it does",
		defaultState: "detected",
		detectedWhen: "a native judge model is available",
	},
	eval: { summary: "Run Python/JS cells with browser, computer, and binary-analysis helpers", defaultState: "on" },
	task: { summary: "Launch subagents for parallel work", defaultState: "on" },
	wait: { summary: "Wait for background jobs", defaultState: "on" },
	todo: { summary: "Track a todo list", defaultState: "on" },
	ask: { summary: "Ask the user questions (interactive mode only)", defaultState: "on" },
	web_search: { summary: "Search the web", defaultState: "on" },
	lsp: { summary: "Language server queries (code intelligence)", defaultState: "on" },
	ast_edit: { summary: "Rewrite code with AST patterns", defaultState: "on" },
	debug: { summary: "Debug a running process over DAP", defaultState: "on" },
	ast_grep: { summary: "Search code with AST patterns", defaultState: "off" },
	github: { summary: "Query and act on GitHub repositories, issues, and PRs", defaultState: "off" },
	gitlab: { summary: "Query and act on GitLab projects, issues, MRs, and CI pipelines", defaultState: "off" },
	checkpoint: { summary: "Mark a conversation checkpoint before exploratory work", defaultState: "off" },
	rewind: { summary: "Rewind to a saved checkpoint", defaultState: "off" },
	context_notes: { summary: "Read or replace the session's persistent context notes", defaultState: "off" },
	new_context: { summary: "Request a fresh context window after the current turn", defaultState: "off" },
	retain: { summary: "Store facts in long-term memory", defaultState: "off" },
	recall: { summary: "Search long-term memory", defaultState: "off" },
	reflect: { summary: "Synthesize an answer from long-term memory", defaultState: "off" },
	memory_edit: { summary: "Edit or forget long-term memories", defaultState: "off" },
	learn: { summary: "Capture reusable lessons in long-term memory", defaultState: "off" },
	manage_skill: { summary: "Create, update, or delete managed skills", defaultState: "off" },
	security_scan: { summary: "Run security scans", defaultState: "off" },
	wasm_inspect: { summary: "Inspect WebAssembly modules", defaultState: "on" },
	r2_inspect: { summary: "Analyze binaries with radare2", defaultState: "on" },
	dotnet_inspect: { summary: "Inspect .NET assemblies and IL", defaultState: "on" },
	ghidra_inspect: { summary: "Decompile and analyze binaries with Ghidra", defaultState: "on" },
	droidasc: { summary: "Analyze Android apps with DroidASC", defaultState: "on" },
	android_package_inspect: { summary: "Inspect APK, DEX, and Android package artifacts", defaultState: "on" },
	android_native_workflow: { summary: "Run Android native reverse engineering workflows", defaultState: "on" },
	app_experiment: { summary: "Run controlled application experiments", defaultState: "on" },
	runtime_analyze: { summary: "Analyze runtime behavior and execution state", defaultState: "on" },
	dex_patch: { summary: "Patch Android DEX bytecode", defaultState: "on" },
	apk_artifact: { summary: "Inspect and extract APK build artifacts", defaultState: "on" },
	adb_observe: { summary: "Observe Android devices and processes via ADB", defaultState: "on" },
	frida: { summary: "Run Frida scripts and instrumentation", defaultState: "on" },
	frida_session: { summary: "Manage persistent Frida instrumentation sessions", defaultState: "on" },
	websocket_observe: { summary: "Observe and inspect WebSocket traffic", defaultState: "on" },
	windows_observe: { summary: "Observe Windows processes and API activity", defaultState: "on" },
	triage: { summary: "Perform rapid initial binary and target triage", defaultState: "on" },
	evidence: { summary: "Record and query reverse engineering evidence", defaultState: "on" },
	javascript_application: { summary: "Analyze bundled JavaScript applications", defaultState: "on" },
	js_hook_preset: { summary: "Generate and apply JS hook presets", defaultState: "on" },
	browser_reverse_session: { summary: "Manage browser reverse engineering sessions", defaultState: "on" },
	sourcemap_inspect: { summary: "Inspect and recover JavaScript source maps", defaultState: "on" },
	pcap_inspect: { summary: "Inspect PCAP/PCAPNG network captures", defaultState: "on" },
	sqlite_inspect: { summary: "Inspect SQLite databases", defaultState: "on" },
	firmware_inspect: { summary: "Inspect firmware images and embedded filesystems", defaultState: "on" },
	crashdump_inspect: { summary: "Analyze crash dumps and minidumps", defaultState: "on" },
	binary_metadata_inspect: { summary: "Inspect Go, Rust, and native binary metadata", defaultState: "on" },
	elf_inspect: { summary: "Inspect ELF binaries, symbols, and sections", defaultState: "on" },
	format_inspect: { summary: "Inspect binary file formats and containers", defaultState: "on" },
	protocol_sequence: { summary: "Analyze and validate protocol state sequences", defaultState: "on" },
	algorithm_verify: { summary: "Verify recovered algorithms against test vectors", defaultState: "on" },
	capability_inspect: { summary: "Inspect target capabilities and attack surface", defaultState: "on" },
	evm_inspect: { summary: "Inspect and disassemble EVM bytecode", defaultState: "on" },
	binary_diff: { summary: "Diff binaries and functions", defaultState: "on" },
	reverse_workflow: { summary: "Manage reverse engineering workflow plans", defaultState: "on" },
	reverse_runtime_session: { summary: "Manage reverse runtime session state", defaultState: "on" },
	reverse_knowledge: { summary: "Query and govern reverse engineering knowledge", defaultState: "on" },
	reverse_workspace: { summary: "Manage reverse engineering workspace artifacts", defaultState: "on" },
	replication_ledger: { summary: "Track target replication ledger entries", defaultState: "on" },
	ui_surface_capture: { summary: "Capture and analyze UI surfaces", defaultState: "on" },
	feature_graph: { summary: "Trace and model target feature graphs", defaultState: "on" },
	reverse_dynamic_evidence: { summary: "Capture and correlate dynamic reverse evidence", defaultState: "on" },
	reverse_capability: { summary: "Query reverse engineering capability readiness", defaultState: "on" },
	native_mcp_session: { summary: "Manage native MCP analysis sessions", defaultState: "on" },
	unidbg: { summary: "Emulate Android native code with Unidbg", defaultState: "on" },
	triton_analyze: { summary: "Perform symbolic and taint analysis with Triton", defaultState: "on" },
	vmp_dump: { summary: "Dump VM-protected code and execution artifacts", defaultState: "on" },
	native_devirtualize: { summary: "Devirtualize protected native routines", defaultState: "on" },
	dex_unpack: { summary: "Unpack protected Android DEX files", defaultState: "on" },
	dex_repair: { summary: "Repair damaged Android DEX headers and tables", defaultState: "on" },
	instruction_trace: { summary: "Capture and analyze native instruction traces", defaultState: "on" },
	dex_search: { summary: "Search Android DEX bytecode and strings", defaultState: "on" },
	deobfuscate: { summary: "Deobfuscate code and control flow", defaultState: "on" },
	native_recover: { summary: "Recover native structures and routines", defaultState: "on" },
};

export const HIDDEN_TOOL_NAMES = ["yield", "goal", "think"] as const;

export type HiddenToolName = (typeof HIDDEN_TOOL_NAMES)[number];

const LEGACY_BUILTIN_TOOL_NAME_ALIASES: ReadonlyMap<string, BuiltinToolName> = new Map([
	["search", "grep"],
	["android_analyze", "droidasc"],
	["binary_triage", "triage"],
	["evidence_ledger", "evidence"],
	["frida_observe", "frida"],
	["frida_exec", "frida"],
	["frida-session", "frida_session"],
	["frida_sessions", "frida_session"],
	["reverse_dynamic_session", "frida_session"],
	["reverse-dynamic-session", "frida_session"],
	["dynamic_session", "frida_session"],
	["analyze_javascript_application", "javascript_application"],
	["dotnet_analyze", "dotnet_inspect"],
	["dotnet", "dotnet_inspect"],
	["ghidra", "ghidra_inspect"],
	["ghidra_bridge", "ghidra_inspect"],
	["jshook", "js_hook_preset"],
	["jshook_preset", "js_hook_preset"],
	["generate_js_hook", "js_hook_preset"],
	["browser_reverse", "browser_reverse_session"],
	["browser_hook", "browser_reverse_session"],
	["browser_session", "browser_reverse_session"],
	["sourcemap", "sourcemap_inspect"],
	["sourcemap_recover", "sourcemap_inspect"],
	["source_map_inspect", "sourcemap_inspect"],
	["apk_inspect", "android_package_inspect"],
	["dex_inspect", "android_package_inspect"],
	["android_inspect", "android_package_inspect"],
	["pcap", "pcap_inspect"],
	["pcapng", "pcap_inspect"],
	["pcap_analyze", "pcap_inspect"],
	["packet_inspect", "pcap_inspect"],
	["sqlite", "sqlite_inspect"],
	["sqlite3", "sqlite_inspect"],
	["sqlite_analyze", "sqlite_inspect"],
	["db_inspect", "sqlite_inspect"],
	["firmware", "firmware_inspect"],
	["firmware_analyze", "firmware_inspect"],
	["binwalk", "firmware_inspect"],
	["rom_inspect", "firmware_inspect"],
	["crashdump", "crashdump_inspect"],
	["crash_dump", "crashdump_inspect"],
	["coredump", "crashdump_inspect"],
	["core_dump", "crashdump_inspect"],
	["minidump", "crashdump_inspect"],
	["crash_inspect", "crashdump_inspect"],
	["core_inspect", "crashdump_inspect"],
	["go_metadata", "binary_metadata_inspect"],
	["rust_metadata", "binary_metadata_inspect"],
	["binary_metadata", "binary_metadata_inspect"],
	["metadata_inspect", "binary_metadata_inspect"],
	["evm", "evm_inspect"],
	["evm_disasm", "evm_inspect"],
	["bytecode_inspect", "evm_inspect"],
	["bindiff", "binary_diff"],
	["bin_diff", "binary_diff"],
	["binary_compare", "binary_diff"],
	["workflow", "reverse_workflow"],
	["reverse_orchestrator", "reverse_workflow"],
	["rev_workflow", "reverse_workflow"],
	["reverse_recovery", "reverse_workflow"],
	["workflow_recovery", "reverse_workflow"],
	["retry_plan", "reverse_workflow"],
	["auto_advance", "reverse_workflow"],
	["reverse_advance", "reverse_workflow"],
	["runtime_session", "reverse_runtime_session"],
	["reverse_session", "reverse_runtime_session"],
	["runtime_registry", "reverse_runtime_session"],
	["reverse_runtime_registry", "reverse_runtime_session"],
	["reverse-knowledge", "reverse_knowledge"],
	["rev_knowledge", "reverse_knowledge"],
	["knowledge_store", "reverse_knowledge"],
	["knowledge_audit", "reverse_knowledge"],
	["knowledge_governance", "reverse_knowledge"],
	["reverse-workspace", "reverse_workspace"],
	["rea_workspace", "reverse_workspace"],
	["workspace", "reverse_workspace"],
	["replication-ledger", "replication_ledger"],
	["blueprint_ledger", "replication_ledger"],
	["ui-surface-capture", "ui_surface_capture"],
	["ui_capture", "ui_surface_capture"],
	["feature-graph", "feature_graph"],
	["feature_trace", "feature_graph"],
	["dynamic_evidence", "reverse_dynamic_evidence"],
	["reverse-dynamic-evidence", "reverse_dynamic_evidence"],
	["dynamic_closure", "reverse_dynamic_evidence"],
	["reverse_dynamic_closure", "reverse_dynamic_evidence"],
	["capability", "reverse_capability"],
	["capabilities", "reverse_capability"],
	["reverse-capability", "reverse_capability"],
	["reverse_capabilities", "reverse_capability"],
]);
const CANONICAL_TOOL_NAMES: ReadonlySet<string> = new Set([...BUILTIN_TOOL_NAMES, ...HIDDEN_TOOL_NAMES]);

/** Whether `name` is a canonical built-in or hidden tool ID. */
export function isCanonicalToolName(name: string): boolean {
	return CANONICAL_TOOL_NAMES.has(name);
}

/** Canonicalize built-in IDs and legacy aliases. Leave plugin names unchanged. */
export function normalizeToolName(name: string): string {
	const lower = name.toLowerCase();
	const aliased = LEGACY_BUILTIN_TOOL_NAME_ALIASES.get(lower);
	if (aliased) return aliased;
	return CANONICAL_TOOL_NAMES.has(lower) ? lower : name;
}

/** Lowercased Claude Code tool names with a reverse equivalent; Claude-only tools (`ExitPlanMode`, `KillShell`) have none. */
const CLAUDE_CODE_TOOL_NAMES: ReadonlyMap<string, BuiltinToolName> = new Map([
	["task", "task"],
	["agent", "task"],
	["bash", "bash"],
	["read", "read"],
	["notebookread", "read"],
	["ls", "read"],
	["webfetch", "read"],
	["skill", "read"],
	["write", "write"],
	["edit", "edit"],
	["multiedit", "edit"],
	["notebookedit", "edit"],
	["glob", "glob"],
	["grep", "grep"],
	["websearch", "web_search"],
	["todowrite", "todo"],
	["todoread", "todo"],
	["askuserquestion", "ask"],
]);

/** Canonicalize a tool name written in the Claude Code dialect, falling back to {@link normalizeToolName}. */
export function normalizeClaudeCodeToolName(name: string): string {
	return CLAUDE_CODE_TOOL_NAMES.get(name.toLowerCase()) ?? normalizeToolName(name);
}

/** Normalize and deduplicate tool names while preserving first-seen order. */
export function normalizeToolNames(names: Iterable<string>): string[] {
	return [...new Set(Array.from(names, normalizeToolName))];
}

/**
 * Presentation order of an enabled tool set: built-ins keep their given order, then every other tool
 * sorted by name, so tool arrival order (MCP connects, extension registration) cannot change the
 * cached request prefix between launches (issue #20327).
 */
export function presentationOrder(names: readonly string[], builtIns: ReadonlySet<string>): string[] {
	const others = names.filter(name => !builtIns.has(name)).sort();
	return [...names.filter(name => builtIns.has(name)), ...others];
}

/** The name the model calls tool `name` by (its custom wire name when it declares one), for prompts that reference it. */
export function toolWireName(registry: ReadonlyMap<string, AgentTool>, name: string): string {
	const tool = registry.get(name);
	return typeof tool?.customWireName === "string" ? tool.customWireName : name;
}

/** MCP tool names carry the `mcp__<server>_<tool>` prefix minted by `createMCPToolName`. */
export function isMCPToolName(name: string): boolean {
	return name.startsWith("mcp__");
}
