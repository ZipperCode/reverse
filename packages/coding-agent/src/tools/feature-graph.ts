import * as path from "node:path";
import type { AgentTool, AgentToolContext, AgentToolResult, ToolApprovalDecision } from "@reverse/agent";
import { type } from "@reverse/reversetype";
import { ToolError } from "./tool-errors";
import { getProjectDir, prompt } from "@reverse/utils";
import { EvidenceStore } from "../evidence/store";
import featureGraphDescription from "../prompts/tools/feature-graph.md" with { type: "text" };
import {
	DEFAULT_WORKSPACE_DIR,
	atomicWriteFile,
	assertWithinPath,
	bindReplicationEvidence,
	deterministicJsonStringify,
	redactSecrets,
	type EvidenceCaseKind,
} from "../reverse-workspace";
import {
	buildAndroidFeatureGraph,
	buildJsFeatureGraph,
	getFeatureGraphDir,
	listFeatureGraphs,
	loadFeatureGraph,
	sanitizeGraphId,
	saveFeatureGraph,
	traceFeatureFlow,
	type FeatureGraph,
	type FeatureTraceResult,
} from "../reverse-workspace/feature-graph";
import type { ToolSession } from "./index";
import { resolveReadPath } from "./path-utils";
import { throwIfAborted } from "./tool-errors";

const featureGraphSchema = type({
	action: type
		.enumerated("build_js", "build_android", "trace", "show", "list")
		.describe(
			"Action: build_js (build static JS/TS/Electron feature graph from directory, file, or .asar/.zip), build_android (build Android feature graph from decompiled directory or inventory JSON), trace (bounded causal flow trace from seed symbol/endpoint/channel/route), show (inspect a saved graph), list (list saved graphs)",
		),
	"workspace_path?": type("string").describe("Workspace directory relative to project root (default '.reverse')"),
	"graph_id?": type("string").describe(
		"Stable slug identifying the saved feature graph (required for trace/show; optional override for build_*)",
	),
	"path?": type("string").describe("Target file, directory, or archive path (required for build_js / build_android)"),
	"include_node_modules?": type("boolean").describe("Include node_modules during build_js (default false)"),
	"max_files?": type("number.integer >= 1").describe(
		"Max source files to scan during build_* (default 300, max 2000)",
	),
	// Trace options
	"seeds?": type("string[]").describe(
		"Seed substrings to match nodes (e.g. ['login', '/api/v1/auth', 'ipc:auth:login']) for action='trace'",
	),
	"direction?": type
		.enumerated("downstream", "upstream", "both")
		.describe("Traversal direction for action='trace' (default 'both')"),
	"max_depth?": type("number.integer >= 1").describe("Max traversal hops for action='trace' (default 6, max 20)"),
	"max_nodes?": type("number.integer >= 1").describe("Max nodes returned by action='trace' (default 80, max 500)"),
	// Evidence & Ledger integration
	"feature?": type("string").describe("Optional business feature slug for EvidenceStore tagging"),
	"record_evidence?": type("boolean").describe("Record a static_candidate Fact in EvidenceStore (default false)"),
	"bind_item_id?": type("string").describe("Optional replication_ledger item_id to bind trace/graph evidence to"),
	"case_kind?": type
		.enumerated("happy_path", "error_or_deny", "edge_or_empty", "state_transition")
		.describe("Scenario case_kind when bind_item_id is supplied (default 'happy_path')"),
});

export type FeatureGraphParams = typeof featureGraphSchema.infer;

export interface FeatureGraphDetails {
	action: FeatureGraphParams["action"];
	graph_id?: string;
	graph_path?: string;
	trace_path?: string;
	graph?: FeatureGraph;
	trace?: FeatureTraceResult;
	graphs?: Array<{
		graph_id: string;
		platform: string;
		target: string;
		node_count: number;
		edge_count: number;
		relative_path: string;
	}>;
	evidence_id?: string;
	bound_item_id?: string;
}

function formatGraphSummary(graph: FeatureGraph, relPath: string): string {
	const lines = [
		`# Feature Graph: \`${graph.graph_id}\` (${graph.platform})`,
		"",
		`- **Target**: \`${graph.target}\``,
		`- **Saved Path**: \`${relPath}\``,
		`- **Files Analyzed**: ${graph.stats.files_analyzed}`,
		`- **Nodes**: ${graph.stats.node_count} (${
			Object.entries(graph.stats.by_node_kind)
				.map(([k, v]) => `${k}=${v}`)
				.join(", ") || "none"
		})`,
		`- **Edges**: ${graph.stats.edge_count} (${
			Object.entries(graph.stats.by_edge_kind)
				.map(([k, v]) => `${k}=${v}`)
				.join(", ") || "none"
		})`,
		`- **Unresolved Dynamic Sites**: ${graph.stats.unresolved_count}`,
	];
	const endpoints = graph.nodes.filter(n => n.kind === "endpoint").slice(0, 10);
	const ipc = graph.nodes.filter(n => n.kind === "ipc_channel").slice(0, 10);
	const routes = graph.nodes.filter(n => n.kind === "route").slice(0, 10);
	const persistence = graph.nodes.filter(n => n.kind === "persistence").slice(0, 10);
	if (endpoints.length > 0) {
		lines.push("", "## Sample Endpoints", ...endpoints.map(n => `- \`${n.label}\``));
	}
	if (ipc.length > 0) {
		lines.push("", "## Sample IPC Channels", ...ipc.map(n => `- \`${n.label}\``));
	}
	if (routes.length > 0) {
		lines.push("", "## Sample Routes", ...routes.map(n => `- \`${n.label}\``));
	}
	if (persistence.length > 0) {
		lines.push("", "## Sample Persistence Touchpoints", ...persistence.map(n => `- \`${n.label}\``));
	}
	return lines.join("\n");
}

function formatTraceSummary(trace: FeatureTraceResult, traceRelPath?: string): string {
	const lines = [
		`# Feature Flow Trace: \`${trace.graph_id}\``,
		"",
		`- **Seeds**: ${trace.seeds.map(s => `\`${s}\``).join(", ")} (matched ${trace.matched_seeds.length} node(s))`,
		`- **Direction**: \`${trace.direction}\` (max_depth=${trace.max_depth}${trace.truncated ? ", truncated" : ""})`,
		`- **Reached**: ${trace.nodes.length} node(s), ${trace.edges.length} edge(s)`,
		...(traceRelPath ? [`- **Trace Artifact**: \`${traceRelPath}\``] : []),
		"",
		"## Touched Surfaces & Contracts",
		`- **Endpoints (${trace.touches.endpoints.length})**: ${trace.touches.endpoints.map(n => `\`${n.label}\``).join(", ") || "none"}`,
		`- **IPC Channels (${trace.touches.ipc_channels.length})**: ${trace.touches.ipc_channels.map(n => `\`${n.label}\``).join(", ") || "none"}`,
		`- **Routes (${trace.touches.routes.length})**: ${trace.touches.routes.map(n => `\`${n.label}\``).join(", ") || "none"}`,
		`- **Persistence (${trace.touches.persistence.length})**: ${trace.touches.persistence.map(n => `\`${n.label}\``).join(", ") || "none"}`,
		`- **Components (${trace.touches.components.length})**: ${trace.touches.components.map(n => `\`${n.label}\``).join(", ") || "none"}`,
		`- **Native Symbols (${trace.touches.native_symbols.length})**: ${trace.touches.native_symbols.map(n => `\`${n.label}\``).join(", ") || "none"}`,
	];

	if (trace.paths.length > 0) {
		lines.push("", "## Causal Paths");
		for (const p of trace.paths.slice(0, 15)) {
			const chain = p.nodes
				.map((node, idx) => (idx === 0 ? `\`${node}\`` : `--(${p.edge_kinds[idx - 1]})--> \`${node}\``))
				.join(" ");
			lines.push(`- ${chain}`);
		}
	}

	if (trace.unresolved.length > 0) {
		lines.push("", "## Unresolved Dynamic Call Sites (Need Runtime Verification)");
		for (const u of trace.unresolved.slice(0, 15)) {
			lines.push(`- \`${u.file}:${u.line}\` [${u.kind}]: \`${u.expression}\``);
		}
	}
	return lines.join("\n");
}

export class FeatureGraphTool implements AgentTool<typeof featureGraphSchema, FeatureGraphDetails> {
	readonly name = "feature_graph";
	readonly label = "Business Feature Graph & Flow Tracer";
	readonly summary =
		"Build persistent static cross-module business-feature graphs (modules, functions, IPC channels, HTTP/WS endpoints, routes, persistence, Android components/JNI) and trace bounded causal flows for replication blueprints.";
	readonly description: string;
	readonly parameters = featureGraphSchema;
	readonly strict = true;
	readonly loadMode = "discoverable";
	readonly approval = (args: unknown): ToolApprovalDecision => {
		if (args && typeof args === "object" && "action" in args) {
			const action = String(args.action);
			if (action === "build_js" || action === "build_android") return "write";
			if (action === "trace" && ("bind_item_id" in args || "record_evidence" in args)) return "write";
		}
		return "read";
	};

	constructor(private readonly session: ToolSession) {
		this.description = prompt.render(featureGraphDescription);
	}

	async execute(
		_toolCallId: string,
		params: FeatureGraphParams,
		signal?: AbortSignal,
		_onUpdate?: (result: AgentToolResult<FeatureGraphDetails>) => void,
		_context?: AgentToolContext,
	): Promise<AgentToolResult<FeatureGraphDetails> & { details: FeatureGraphDetails }> {
		throwIfAborted(signal);
		const projectDir = this.session.cwd ?? getProjectDir();
		const workspacePath = params.workspace_path || DEFAULT_WORKSPACE_DIR;

		const maybeRecordAndBind = async (
			locator: string,
			title: string,
			content: string,
			artifactPath: string,
		): Promise<{ evidenceId?: string; boundItemId?: string }> => {
			if (!params.record_evidence && !params.bind_item_id) return {};
			const evidenceStore = new EvidenceStore({ repositoryRoot: projectDir });
			const fact = await evidenceStore.addFact({
				kind: "fact",
				title,
				target: params.path || params.graph_id || "feature_graph",
				sourceTool: "feature_graph",
				locator,
				subject: params.feature || params.graph_id || "feature_graph",
				assurance: "static_candidate",
				content: redactSecrets(content),
				tags: ["feature-graph", ...(params.feature ? [params.feature] : [])],
			});

			let boundItemId: string | undefined;
			if (params.bind_item_id) {
				await bindReplicationEvidence(
					projectDir,
					evidenceStore,
					{
						item_id: params.bind_item_id,
						case_kind: (params.case_kind ?? "happy_path") as EvidenceCaseKind,
						evidence_ids: [fact.id],
						artifacts: [{ path: artifactPath, kind: "call_chain", note: title }],
						notes: title,
					},
					workspacePath,
				);
				boundItemId = params.bind_item_id;
			}
			return { evidenceId: fact.id, boundItemId };
		};

		try {
			switch (params.action) {
				case "build_js": {
					if (!params.path?.trim()) {
						throw new ToolError("'path' is required for action='build_js'.");
					}
					const targetPath = await resolveReadPath(params.path, projectDir);
					const graph = await buildJsFeatureGraph(targetPath, {
						graphId: params.graph_id,
						includeNodeModules: params.include_node_modules,
						maxFiles: params.max_files,
					});
					const saved = await saveFeatureGraph(projectDir, graph, workspacePath);
					const { evidenceId, boundItemId } = await maybeRecordAndBind(
						`feature-graph:${graph.graph_id}`,
						`Built JS feature graph '${graph.graph_id}' (${graph.stats.node_count} nodes, ${graph.stats.edge_count} edges)`,
						`Analyzed ${graph.stats.files_analyzed} file(s) from ${params.path}; found ${graph.stats.node_count} nodes, ${graph.stats.edge_count} edges, and ${graph.stats.unresolved_count} unresolved dynamic sites.`,
						saved.relativePath,
					);
					return {
						content: [{ type: "text", text: formatGraphSummary(graph, saved.relativePath) }],
						details: {
							action: "build_js",
							graph_id: graph.graph_id,
							graph_path: saved.relativePath,
							graph,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
						},
					};
				}

				case "build_android": {
					if (!params.path?.trim()) {
						throw new ToolError("'path' is required for action='build_android'.");
					}
					const targetPath = await resolveReadPath(params.path, projectDir);
					const graph = await buildAndroidFeatureGraph(targetPath, {
						graphId: params.graph_id,
						maxFiles: params.max_files,
					});
					const saved = await saveFeatureGraph(projectDir, graph, workspacePath);
					const { evidenceId, boundItemId } = await maybeRecordAndBind(
						`feature-graph:${graph.graph_id}`,
						`Built Android feature graph '${graph.graph_id}' (${graph.stats.node_count} nodes, ${graph.stats.edge_count} edges)`,
						`Analyzed ${graph.stats.files_analyzed} file(s) from ${params.path}; found ${graph.stats.node_count} nodes and ${graph.stats.edge_count} edges.`,
						saved.relativePath,
					);
					return {
						content: [{ type: "text", text: formatGraphSummary(graph, saved.relativePath) }],
						details: {
							action: "build_android",
							graph_id: graph.graph_id,
							graph_path: saved.relativePath,
							graph,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
						},
					};
				}

				case "trace": {
					if (!params.graph_id?.trim()) {
						throw new ToolError("'graph_id' is required for action='trace'.");
					}
					if (!params.seeds || params.seeds.length === 0) {
						throw new ToolError("'seeds' must contain at least one search term for action='trace'.");
					}
					const graph = await loadFeatureGraph(projectDir, params.graph_id, workspacePath);
					if (!graph) {
						throw new ToolError(`Feature graph '${params.graph_id}' not found in workspace '${workspacePath}'.`);
					}
					const trace = traceFeatureFlow(graph, {
						seeds: params.seeds,
						direction: params.direction ?? "both",
						maxDepth: params.max_depth ?? 6,
						maxNodes: params.max_nodes ?? 80,
					});

					let traceRelPath: string | undefined;
					if (params.record_evidence || params.bind_item_id) {
						const slug = sanitizeGraphId(`${graph.graph_id}-${params.feature || params.seeds[0] || "trace"}`);
						const traceDest = assertWithinPath(
							getFeatureGraphDir(projectDir, workspacePath),
							`${slug}.trace.json`,
						);
						await atomicWriteFile(traceDest, deterministicJsonStringify(trace));
						traceRelPath = path.relative(projectDir, traceDest);
					}

					const { evidenceId, boundItemId } = traceRelPath
						? await maybeRecordAndBind(
								`feature-trace:${graph.graph_id}#${params.seeds.join(",")}`,
								`Traced feature flow in '${graph.graph_id}' from seeds [${params.seeds.join(", ")}]`,
								`Reached ${trace.nodes.length} node(s), ${trace.touches.endpoints.length} endpoint(s), ${trace.touches.ipc_channels.length} IPC channel(s), ${trace.touches.routes.length} route(s), ${trace.touches.persistence.length} persistence key(s), and ${trace.unresolved.length} unresolved dynamic site(s).`,
								traceRelPath,
							)
						: {};

					return {
						content: [{ type: "text", text: formatTraceSummary(trace, traceRelPath) }],
						details: {
							action: "trace",
							graph_id: graph.graph_id,
							trace_path: traceRelPath,
							trace,
							evidence_id: evidenceId,
							bound_item_id: boundItemId,
						},
					};
				}

				case "show": {
					if (!params.graph_id?.trim()) {
						throw new ToolError("'graph_id' is required for action='show'.");
					}
					const graph = await loadFeatureGraph(projectDir, params.graph_id, workspacePath);
					if (!graph) {
						throw new ToolError(`Feature graph '${params.graph_id}' not found in workspace '${workspacePath}'.`);
					}
					const relPath = path.relative(
						projectDir,
						assertWithinPath(
							getFeatureGraphDir(projectDir, workspacePath),
							`${sanitizeGraphId(graph.graph_id)}.json`,
						),
					);
					return {
						content: [{ type: "text", text: formatGraphSummary(graph, relPath) }],
						details: {
							action: "show",
							graph_id: graph.graph_id,
							graph_path: relPath,
							graph,
						},
					};
				}

				case "list": {
					const graphs = await listFeatureGraphs(projectDir, workspacePath);
					const lines = ["# Saved Feature Graphs", ""];
					if (graphs.length === 0) {
						lines.push("_No feature graphs built yet._");
					} else {
						for (const g of graphs) {
							lines.push(
								`- \`${g.graph_id}\` (${g.platform}): ${g.node_count} nodes, ${g.edge_count} edges — \`${g.relative_path}\``,
							);
						}
					}
					return {
						content: [{ type: "text", text: lines.join("\n") }],
						details: {
							action: "list",
							graphs,
						},
					};
				}
			}
		} catch (error) {
			if (error instanceof ToolError) throw error;
			throw new ToolError(error instanceof Error ? error.message : String(error));
		}
	}
}
