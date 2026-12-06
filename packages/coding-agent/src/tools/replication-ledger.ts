import * as path from "node:path";
import type { AgentTool, AgentToolContext, AgentToolResult, ToolApprovalDecision } from "@reverse/agent";
import { type } from "@reverse/reversetype";
import { getProjectDir, prompt } from "@reverse/utils";
import { ToolError } from "@reverse/tui/tools/tool-errors";
import { EvidenceStore } from "../evidence/store";
import replicationLedgerDescription from "../prompts/tools/replication-ledger.md" with { type: "text" };
import { ReverseWorkflowStore } from "../reverse-workflow/store";
import {
	BLUEPRINT_LAYERS,
	DEFAULT_WORKSPACE_DIR,
	bindReplicationEvidence,
	deriveReplicationItems,
	evaluateReplicationLedger,
	exportReplicationBlueprint,
	loadReplicationLedger,
	reviewReplicationSpecItem,
	upsertReplicationItems,
	type BlueprintArtifactKind,
	type BlueprintLayer,
	type EvidenceCaseKind,
	type ExportBlueprintResult,
	type ReplicationArtifactAttachment,
	type ReplicationLedgerDocument,
	type ReplicationLedgerEvaluation,
	type ReplicationSpecItem,
	type ReplicationSpecStatus,
} from "../reverse-workspace";
import type { ToolSession } from "./index";
import { throwIfAborted } from "./tool-errors";

const layerEnum = type.enumerated("ui_surface", "feature_flow", "interface_contract", "persistence_effect");
const caseKindEnum = type.enumerated("happy_path", "error_or_deny", "edge_or_empty", "state_transition");
const assuranceEnum = type.enumerated(
	"static_candidate",
	"dynamic_call_observation",
	"algorithm_recovery",
	"independent_reproduction",
);
const artifactKindEnum = type.enumerated(
	"screenshot",
	"ui_tree",
	"har_or_replay",
	"schema",
	"call_chain",
	"test_vectors",
);

const specItemInputSchema = type({
	"id?": type("string").describe("Optional stable spec item ID; defaults to deterministic hash of layer + target"),
	feature: type("string").describe("Business module or feature slug, e.g. 'auth.login', 'order.export'"),
	layer: layerEnum.describe("Blueprint layer: ui_surface, feature_flow, interface_contract, or persistence_effect"),
	target: type("string").describe("Canonical target coordinate, e.g. 'route:/orders', 'POST /api/v1/orders', 'ipc:export'"),
	title: type("string").describe("Concise title describing the behavior or surface to replicate"),
	"description?": type("string").describe("Detailed behavioral/visual/protocol specification notes"),
	"required_cases?": caseKindEnum
		.array()
		.describe("Required evidence scenarios (default ['happy_path'])"),
	"min_assurance?": assuranceEnum.describe("Minimum evidence assurance tier required for completeness"),
	"required_artifacts?": artifactKindEnum
		.array()
		.describe("Required artifact types (e.g. ['screenshot', 'ui_tree'] or ['har_or_replay', 'test_vectors'])"),
	"source_node?": type("string").describe("Optional graph/symbol/file coordinate where this item was discovered"),
});

const artifactAttachmentSchema = type({
	path: type("string").describe("Relative path inside the project directory"),
	"kind?": artifactKindEnum.describe("Artifact category"),
	"note?": type("string").describe("Short description of what this artifact demonstrates"),
});

const replicationLedgerSchema = type({
	action: type
		.enumerated("upsert", "bind", "review", "derive", "evaluate", "show", "export")
		.describe(
			"Ledger action: upsert (register/update spec items), bind (attach verified EvidenceStore IDs & artifact files to a case), review (mark out_of_scope/deferred/in_scope), derive (auto-derive items from EvidenceStore, workflow, or inventory JSON), evaluate (compute coverage & open gaps), show (list/filter items), export (write self-contained .reverse/blueprint/ package)",
		),
	"workspace_path?": type("string").describe("Workspace directory relative to project root (default '.reverse')"),
	"output_dir?": type("string").describe("Optional custom output directory relative to project root for 'export'"),
	"workflow_id?": type("string").describe("Optional workflow ID to associate metadata or derive acceptance criteria"),
	"goal?": type("string").describe("Replication goal recorded in the ledger metadata (for upsert)"),
	"target_name?": type("string").describe("Official target software name (for upsert)"),
	"target_path?": type("string").describe("Official target path or URL (for upsert)"),
	"target_version?": type("string").describe("Official target software version (for upsert)"),
	"target_sha256?": type("string").describe("Official target SHA-256 hash (for upsert)"),
	"items?": specItemInputSchema.array().describe("Spec items to register or update (for upsert)"),
	"item_id?": type("string").describe("Target spec item ID (required for bind and review)"),
	"case_kind?": caseKindEnum.describe("Evidence scenario being satisfied (required for bind)"),
	"evidence_ids?": type("string[]").describe("Existing EvidenceStore record IDs to bind (for bind)"),
	"artifact_paths?": type("string[]").describe("Project-relative artifact file paths to bind (for bind)"),
	"artifacts?": artifactAttachmentSchema.array().describe("Typed artifact attachments to bind (for bind)"),
	"notes?": type("string").describe("Notes explaining how the bound evidence proves the scenario (for bind)"),
	"decision?": type
		.enumerated("in_scope", "out_of_scope", "deferred")
		.describe("Scope review decision (required for review)"),
	"reason?": type("string").describe("Justification for scope review decision (for review)"),
	"input_path?": type("string").describe("Optional project-relative JSON inventory file for 'derive'"),
	"feature?": type("string").describe("Optional feature filter (for show)"),
	"layer?": layerEnum.describe("Optional layer filter (for show)"),
	"status?": type
		.enumerated("complete", "partial", "missing", "invalidated", "out_of_scope", "deferred")
		.describe("Optional evaluation status filter (for show)"),
});

export type ReplicationLedgerParams = typeof replicationLedgerSchema.infer;

export interface ReplicationLedgerDetails {
	action: ReplicationLedgerParams["action"];
	workspace_dir: string;
	ledger?: ReplicationLedgerDocument;
	items?: ReplicationSpecItem[];
	item?: ReplicationSpecItem;
	added_count?: number;
	evaluation?: ReplicationLedgerEvaluation;
	export_result?: ExportBlueprintResult;
}

function formatEvaluationMarkdown(evaluation: ReplicationLedgerEvaluation): string {
	const lines: string[] = [
		`# Replication Evidence Readiness: ${evaluation.readiness_percent}%`,
		"",
		`- **In-Scope Items**: ${evaluation.in_scope_items} (total ${evaluation.total_items}, excluded ${evaluation.excluded_items})`,
		`- **Complete**: ${evaluation.complete_items} | **Partial**: ${evaluation.partial_items} | **Missing**: ${evaluation.missing_items} | **Invalidated**: ${evaluation.invalidated_items}`,
		"",
		"| Layer | In-Scope | Complete | Partial | Missing | Invalidated |",
		"| --- | ---: | ---: | ---: | ---: | ---: |",
	];
	for (const layer of BLUEPRINT_LAYERS) {
		const s = evaluation.by_layer[layer];
		lines.push(`| \`${layer}\` | ${s.in_scope} | ${s.complete} | ${s.partial} | ${s.missing} | ${s.invalidated} |`);
	}
	if (evaluation.open_gaps.length > 0) {
		lines.push("");
		lines.push("## Open Gaps");
		for (const gap of evaluation.open_gaps.slice(0, 30)) {
			lines.push(`- \`${gap.item_id}\` (\`${gap.feature}\` / \`${gap.layer}\` / \`${gap.target}\`): ${gap.gaps.join("; ")}`);
		}
		if (evaluation.open_gaps.length > 30) {
			lines.push(`- _...and ${evaluation.open_gaps.length - 30} more gap entries._`);
		}
	}
	return lines.join("\n");
}

export class ReplicationLedgerTool
	implements AgentTool<typeof replicationLedgerSchema, ReplicationLedgerDetails>
{
	readonly name = "replication_ledger";
	readonly label = "Replication Evidence Ledger";
	readonly summary =
		"Manage structured replication-evidence specifications across UI surfaces, feature flows, interface contracts, and persistence effects; evaluate evidence completeness against EvidenceStore and export self-contained implementation blueprints.";
	readonly description: string;
	readonly parameters = replicationLedgerSchema;
	readonly strict = true;
	readonly loadMode = "discoverable";
	readonly approval = (args: unknown): ToolApprovalDecision => {
		if (args && typeof args === "object" && "action" in args) {
			const action = String(args.action);
			if (action === "show" || action === "evaluate") return "read";
		}
		return "write";
	};

	constructor(private readonly session: ToolSession) {
		this.description = prompt.render(replicationLedgerDescription);
	}

	async execute(
		_toolCallId: string,
		params: ReplicationLedgerParams,
		signal?: AbortSignal,
		_onUpdate?: (result: AgentToolResult<ReplicationLedgerDetails>) => void,
		_context?: AgentToolContext,
	): Promise<AgentToolResult<ReplicationLedgerDetails> & { details: ReplicationLedgerDetails }> {
		throwIfAborted(signal);

		const projectDir = this.session.cwd ?? getProjectDir();
		const workspacePath = params.workspace_path || DEFAULT_WORKSPACE_DIR;
		const resolvedWorkspaceDir = path.resolve(projectDir, workspacePath);
		const evidenceStore = new EvidenceStore({ repositoryRoot: projectDir });

		try {
			switch (params.action) {
				case "upsert": {
					if (!params.items || params.items.length === 0) {
						throw new ToolError("'items' array with at least one specification item is required for 'upsert'.");
					}
					const targetMeta =
						params.target_name || params.target_path || params.target_version || params.target_sha256
							? {
									...(params.target_name ? { name: params.target_name } : {}),
									...(params.target_path ? { path: params.target_path } : {}),
									...(params.target_version ? { version: params.target_version } : {}),
									...(params.target_sha256 ? { sha256: params.target_sha256 } : {}),
								}
							: undefined;
					const { ledger, upserted } = await upsertReplicationItems(
						projectDir,
						params.items.map(it => ({
							id: it.id,
							feature: it.feature,
							layer: it.layer as BlueprintLayer,
							target: it.target,
							title: it.title,
							description: it.description,
							required_cases: it.required_cases as EvidenceCaseKind[] | undefined,
							min_assurance: it.min_assurance,
							required_artifacts: it.required_artifacts as BlueprintArtifactKind[] | undefined,
							source_node: it.source_node,
						})),
						{
							workspaceDir: workspacePath,
							target: targetMeta,
							workflow_id: params.workflow_id,
							goal: params.goal,
						},
					);
					const lines = [
						`# Upserted ${upserted.length} Replication Spec Item(s)`,
						"",
						`- **Total Ledger Items**: ${ledger.items.length}`,
						...upserted.map(
							it => `- \`${it.id}\` [\`${it.layer}\`] **${it.feature}** — ${it.title} (\`${it.target}\`)`,
						),
					];
					return {
						content: [{ type: "text", text: lines.join("\n") }],
						details: {
							action: "upsert",
							workspace_dir: resolvedWorkspaceDir,
							ledger,
							items: upserted,
						},
					};
				}

				case "bind": {
					if (!params.item_id) {
						throw new ToolError("'item_id' is required for 'bind'.");
					}
					if (!params.case_kind) {
						throw new ToolError("'case_kind' is required for 'bind'.");
					}
					const { ledger, item } = await bindReplicationEvidence(
						projectDir,
						evidenceStore,
						{
							item_id: params.item_id,
							case_kind: params.case_kind as EvidenceCaseKind,
							evidence_ids: params.evidence_ids,
							artifact_paths: params.artifact_paths,
							artifacts: params.artifacts as ReplicationArtifactAttachment[] | undefined,
							notes: params.notes,
						},
						workspacePath,
					);
					const evaluation = await evaluateReplicationLedger(ledger, evidenceStore, projectDir);
					const itemEval = evaluation.items.find(e => e.id === item.id);
					const lines = [
						`# Bound Evidence to \`${item.id}\` (${item.title})`,
						"",
						`- **Case**: \`${params.case_kind}\``,
						`- **Item Status**: \`${itemEval?.status ?? "partial"}\``,
						`- **Overall Readiness**: ${evaluation.readiness_percent}% (${evaluation.complete_items}/${evaluation.in_scope_items})`,
					];
					if (itemEval && itemEval.gaps.length > 0) {
						lines.push(`- **Remaining Gaps**: ${itemEval.gaps.join("; ")}`);
					}
					return {
						content: [{ type: "text", text: lines.join("\n") }],
						details: {
							action: "bind",
							workspace_dir: resolvedWorkspaceDir,
							item,
							evaluation,
						},
					};
				}

				case "review": {
					if (!params.item_id) {
						throw new ToolError("'item_id' is required for 'review'.");
					}
					if (!params.decision) {
						throw new ToolError("'decision' is required for 'review'.");
					}
					const { ledger, item } = await reviewReplicationSpecItem(
						projectDir,
						{
							item_id: params.item_id,
							decision: params.decision,
							reason: params.reason ?? "operator decision",
						},
						workspacePath,
					);
					const evaluation = await evaluateReplicationLedger(ledger, evidenceStore, projectDir);
					return {
						content: [
							{
								type: "text",
								text: `Updated scope decision for \`${item.id}\` to \`${params.decision}\`. Overall readiness: ${evaluation.readiness_percent}% (${evaluation.complete_items}/${evaluation.in_scope_items}).`,
							},
						],
						details: {
							action: "review",
							workspace_dir: resolvedWorkspaceDir,
							item,
							evaluation,
						},
					};
				}

				case "derive": {
					let workflow = null;
					if (params.workflow_id) {
						const wfStore = new ReverseWorkflowStore({ repositoryRoot: projectDir });
						workflow = await wfStore.get(params.workflow_id);
					}
					const derived = await deriveReplicationItems({
						projectDir,
						workspaceDir: workspacePath,
						evidenceStore,
						workflow,
						inputPath: params.input_path,
					});
					const evaluation = await evaluateReplicationLedger(derived.ledger, evidenceStore, projectDir);
					const lines = [
						`# Derived Replication Spec Items`,
						"",
						`- **Added**: ${derived.added_items.length}`,
						`- **Pre-existing**: ${derived.skipped_existing}`,
						`- **Total Ledger Items**: ${derived.ledger.items.length}`,
						`- **Current Readiness**: ${evaluation.readiness_percent}% (${evaluation.complete_items}/${evaluation.in_scope_items})`,
					];
					for (const it of derived.added_items.slice(0, 20)) {
						lines.push(`- \`${it.id}\` [\`${it.layer}\`] **${it.feature}** — ${it.title} (\`${it.target}\`)`);
					}
					return {
						content: [{ type: "text", text: lines.join("\n") }],
						details: {
							action: "derive",
							workspace_dir: resolvedWorkspaceDir,
							ledger: derived.ledger,
							items: derived.added_items,
							added_count: derived.added_items.length,
							evaluation,
						},
					};
				}

				case "evaluate": {
					const ledger = await loadReplicationLedger(projectDir, workspacePath);
					const evaluation = await evaluateReplicationLedger(ledger, evidenceStore, projectDir);
					return {
						content: [{ type: "text", text: formatEvaluationMarkdown(evaluation) }],
						details: {
							action: "evaluate",
							workspace_dir: resolvedWorkspaceDir,
							evaluation,
						},
					};
				}

				case "show": {
					const ledger = await loadReplicationLedger(projectDir, workspacePath);
					const evaluation = await evaluateReplicationLedger(ledger, evidenceStore, projectDir);
					const statusById = new Map<string, ReplicationSpecStatus>();
					for (const ev of evaluation.items) {
						statusById.set(ev.id, ev.status);
					}
					const filtered = ledger.items.filter(it => {
						if (params.feature && it.feature !== params.feature) return false;
						if (params.layer && it.layer !== params.layer) return false;
						if (params.status && statusById.get(it.id) !== params.status) return false;
						return true;
					});
					const lines = [
						`# Replication Ledger (${filtered.length}/${ledger.items.length} items shown)`,
						"",
						...filtered.map(it => {
							const st = statusById.get(it.id) ?? "missing";
							const evCount = it.evidence_bindings.reduce((sum, b) => sum + b.evidence_ids.length, 0);
							return `- \`${it.id}\` [\`${st}\` | \`${it.layer}\`] **${it.feature}** — ${it.title} (\`${it.target}\`, ${evCount} evidence ref(s))`;
						}),
					];
					if (filtered.length === 0) {
						lines.push("_No matching items._");
					}
					return {
						content: [{ type: "text", text: lines.join("\n") }],
						details: {
							action: "show",
							workspace_dir: resolvedWorkspaceDir,
							ledger,
							items: filtered,
							evaluation,
						},
					};
				}

				case "export": {
					let workflow = null;
					if (params.workflow_id) {
						const wfStore = new ReverseWorkflowStore({ repositoryRoot: projectDir });
						workflow = await wfStore.get(params.workflow_id);
					}
					const result = await exportReplicationBlueprint({
						projectDir,
						workspaceDir: workspacePath,
						outputDir: params.output_dir,
						evidenceStore,
						workflow,
					});
					const lines = [
						`# Exported Replication Evidence Blueprint: \`${result.relative_blueprint_dir}\``,
						"",
						`- **Readiness**: ${result.evaluation.readiness_percent}% (${result.evaluation.complete_items}/${result.evaluation.in_scope_items} in-scope complete)`,
						`- **Open Gaps**: ${result.evaluation.open_gaps.length}`,
						`- **Unresolved Unknowns**: ${result.manifest.counts.unknowns_count}`,
						`- **Exported Files**: ${result.created_files.length}`,
						`- **Entry Point**: \`${path.join(result.relative_blueprint_dir, "BLUEPRINT.md")}\``,
					];
					return {
						content: [{ type: "text", text: lines.join("\n") }],
						details: {
							action: "export",
							workspace_dir: resolvedWorkspaceDir,
							evaluation: result.evaluation,
							export_result: result,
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
