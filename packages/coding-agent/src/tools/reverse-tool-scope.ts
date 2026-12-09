/**
 * Target-scoped reverse-engineering tool routing and compact catalog grouping.
 *
 * Keeps all 54 built-in reverse tools reachable via `bash` while letting sessions
 * promote only the 4–7 highest-leverage tools for the detected sample format to
 * top-level native tool schemas, and group the rest into 6 domain tracks.
 */

export interface ReverseToolTrack {
	readonly id: string;
	readonly label: string;
	readonly tools: readonly string[];
}

export const REVERSE_TOOL_TRACKS: readonly ReverseToolTrack[] = [
	{
		id: "binary",
		label: "Binary / Native",
		tools: [
			"triage",
			"ghidra_inspect",
			"r2_inspect",
			"elf_inspect",
			"dotnet_inspect",
			"binary_metadata_inspect",
			"binary_diff",
			"format_inspect",
			"firmware_inspect",
			"crashdump_inspect",
			"native_mcp_session",
		],
	},
	{
		id: "android",
		label: "Android",
		tools: [
			"android_package_inspect",
			"droidasc",
			"android_native_workflow",
			"dex_search",
			"dex_unpack",
			"dex_repair",
			"dex_patch",
			"apk_artifact",
			"adb_observe",
			"app_experiment",
			"unidbg",
		],
	},
	{
		id: "web",
		label: "Web / JS / WASM",
		tools: [
			"javascript_application",
			"sourcemap_inspect",
			"js_hook_preset",
			"browser_reverse_session",
			"wasm_inspect",
			"runtime_analyze",
			"ui_surface_capture",
		],
	},
	{
		id: "network_data",
		label: "Network / Data / EVM",
		tools: [
			"pcap_inspect",
			"websocket_observe",
			"protocol_sequence",
			"sqlite_inspect",
			"evm_inspect",
			"algorithm_verify",
			"capability_inspect",
		],
	},
	{
		id: "dynamic_protection",
		label: "Dynamic / Protection",
		tools: [
			"frida",
			"frida_session",
			"windows_observe",
			"vmp_dump",
			"native_devirtualize",
			"triton_analyze",
			"instruction_trace",
			"deobfuscate",
			"native_recover",
		],
	},
	{
		id: "workflow",
		label: "Workflow / Ledger (use when requested)",
		tools: [
			"reverse_capability",
			"reverse_workflow",
			"reverse_workspace",
			"reverse_runtime_session",
			"evidence",
			"reverse_dynamic_evidence",
			"reverse_knowledge",
			"replication_ledger",
			"feature_graph",
		],
	},
];

export const REVERSE_BUILTIN_TOOL_NAME_SET: ReadonlySet<string> = new Set(
	REVERSE_TOOL_TRACKS.flatMap(track => track.tools),
);

function normalizeFormatKey(rawFormat: string): string {
	const upper = rawFormat.trim().toUpperCase();
	if (
		upper === "PE" ||
		upper === "PE32" ||
		upper === "PE32+" ||
		upper === "COFF" ||
		upper === "DOTNET" ||
		upper === ".NET"
	) {
		return upper === "DOTNET" || upper === ".NET" ? "DOTNET" : "PE";
	}
	if (upper === "ELF" || upper === "SO") return "ELF";
	if (upper === "MACH-O" || upper === "MACHO") return "MACH-O";
	if (upper === "APK" || upper === "AAB" || upper === "DEX") return "APK";
	if (upper === "JS" || upper === "JAVASCRIPT" || upper === "WEB" || upper === "HERMES") return "JS";
	if (upper === "WASM" || upper === "WEBASSEMBLY") return "WASM";
	if (upper === "PCAP" || upper === "PCAPNG") return "PCAP";
	if (upper === "SQLITE" || upper === "SQLITE3") return "SQLITE";
	if (upper === "FIRMWARE") return "FIRMWARE";
	if (upper === "CRASHDUMP" || upper === "MINIDUMP" || upper === "CORE") return "CRASHDUMP";
	if (upper === "EVM") return "EVM";
	return upper;
}

/**
 * Resolve the small, high-leverage tool subset to promote to top-level native calls
 * once a target format (and optional triage indicators) has been identified.
 */
export function resolveFocusedReverseTools(
	format: string | undefined,
	indicators: readonly string[] = [],
): readonly string[] {
	if (!format) return [];
	const key = normalizeFormatKey(format);
	const indicatorSet = new Set(indicators.map(item => item.trim().toLowerCase()));
	const hasIndicator = (...needles: string[]) =>
		needles.some(needle => {
			if (indicatorSet.has(needle)) return true;
			for (const entry of indicatorSet) {
				if (entry.includes(needle)) return true;
			}
			return false;
		});

	let tools: string[];
	switch (key) {
		case "DOTNET":
			tools = ["triage", "dotnet_inspect", "ghidra_inspect", "windows_observe", "reverse_capability"];
			break;
		case "PE":
			tools = [
				"triage",
				"ghidra_inspect",
				"r2_inspect",
				"binary_metadata_inspect",
				"windows_observe",
				"reverse_capability",
			];
			if (hasIndicator("dotnet", "clr", "managed")) {
				tools.splice(1, 0, "dotnet_inspect");
			}
			if (hasIndicator("high_entropy", "vmp", "packed")) {
				tools.push("vmp_dump", "native_devirtualize", "triton_analyze");
			}
			break;
		case "ELF":
			tools = [
				"triage",
				"elf_inspect",
				"ghidra_inspect",
				"r2_inspect",
				"binary_metadata_inspect",
				"frida",
				"reverse_capability",
			];
			break;
		case "MACH-O":
			tools = ["triage", "ghidra_inspect", "r2_inspect", "binary_metadata_inspect", "frida", "reverse_capability"];
			break;
		case "APK":
			tools = [
				"triage",
				"android_package_inspect",
				"droidasc",
				"android_native_workflow",
				"dex_search",
				"frida",
				"reverse_capability",
			];
			break;
		case "JS":
			tools = [
				"triage",
				"javascript_application",
				"sourcemap_inspect",
				"js_hook_preset",
				"browser_reverse_session",
				"websocket_observe",
				"reverse_capability",
			];
			break;
		case "WASM":
			tools = ["triage", "wasm_inspect", "deobfuscate", "algorithm_verify", "reverse_capability"];
			break;
		case "PCAP":
			tools = ["triage", "pcap_inspect", "websocket_observe", "protocol_sequence", "reverse_capability"];
			break;
		case "SQLITE":
			tools = ["triage", "sqlite_inspect", "reverse_capability"];
			break;
		case "FIRMWARE":
			tools = ["triage", "firmware_inspect", "elf_inspect", "r2_inspect", "reverse_capability"];
			break;
		case "CRASHDUMP":
			tools = ["triage", "crashdump_inspect", "binary_metadata_inspect", "r2_inspect", "reverse_capability"];
			break;
		case "EVM":
			tools = ["triage", "evm_inspect", "algorithm_verify", "reverse_capability"];
			break;
		default:
			return [];
	}

	return [...new Set(tools)];
}
