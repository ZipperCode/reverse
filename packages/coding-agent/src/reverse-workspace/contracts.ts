import type { EvidenceAssuranceLevel } from "../evidence/contracts";
import type { TargetFormat, WorkflowStatus, ReverseWorkflowRecord } from "../reverse-workflow/contracts";
import type { EvidenceStore } from "../evidence/store";
export const DEFAULT_WORKSPACE_DIR = ".reverse";

export const WORKSPACE_SUBDIRS = ["target", "workflow", "evidence", "findings", "scripts", "dumps", "reports"] as const;

export type WorkspaceSubdir = (typeof WORKSPACE_SUBDIRS)[number];

export const MAX_SAFE_ARTIFACT_COPY_BYTES = 1024 * 1024; // 1 MiB ceiling for safe inline/script/dump copy
export const MAX_REPORT_CHARS = 131072; // 128 KiB bounded report text
export const MAX_OUTPUT_CHARS = 65536; // 64 KiB bounded summary text

export const WORKSPACE_FILES = {
	MANIFEST: "manifest.json",
	GITIGNORE: ".gitignore",
	TARGET_INFO: "target/target.json",
	WORKFLOW_JSON: "workflow/workflow.json",
	WORKFLOW_MD: "workflow/workflow.md",
	EVIDENCE_JSON: "evidence/evidence.json",
	EVIDENCE_LEDGER: "evidence/ledger.json",
	FINDINGS_JSON: "findings/findings.json",
	FINDINGS_MD: "findings/findings.md",
	REPORT_WORKFLOW: "reports/workflow_report.md",
	REPORT_FINDINGS: "reports/findings_report.md",
	BLUEPRINT_DIR: "blueprint",
	BLUEPRINT_LEDGER: "blueprint/ledger.json",
	BLUEPRINT_MANIFEST: "blueprint/manifest.json",
	BLUEPRINT_README: "blueprint/BLUEPRINT.md",
} as const;
export interface ReverseWorkspaceTargetInfo {
	path: string; // safe relative path to project root
	name: string;
	format: TargetFormat;
	sha256?: string;
	size?: number;
	is_reference: true; // explicit confirmation that original target binary is never mutated or duplicated
	inspected_at: string;
}

export interface ReverseWorkspaceStats {
	steps_total: number;
	steps_completed: number;
	steps_failed: number;
	steps_pending: number;
	steps_skipped: number;
	evidence_total: number;
	facts_count: number;
	hypotheses_count: number;
	hypotheses_verified_count: number;
	conclusions_count: number;
	artifacts_count: number;
	scripts_count: number;
	dumps_count: number;
	reports_count: number;
}

export type ArtifactClassification = "experiment" | "baseline" | "original" | "evidence" | "rollback" | "userfile";

export interface ReverseWorkspaceArtifactRef {
	id: string;
	source_path?: string;
	destination_path?: string;
	kind: "script" | "dump" | "report" | "reference";
	size_bytes?: number;
	sha256?: string;
	copied: boolean; // true if small safe copy placed in workspace; false if kept as safe external reference
	reason?: string;
	classification?: ArtifactClassification;
	protected?: boolean;
}

export interface ReverseWorkspaceFileEntry {
	path: string; // relative to workspace root (e.g. "reports/workflow_report.md")
	size_bytes: number;
	sha256: string;
}

export interface ReverseWorkspaceManifest {
	schema_version: "1.0.0";
	created_at: string;
	updated_at: string;
	workspace_dir: string;
	workflow: {
		id: string;
		format: TargetFormat;
		status: WorkflowStatus;
		goal?: string;
		created_at: string;
		updated_at: string;
	};
	target: ReverseWorkspaceTargetInfo;
	stats: ReverseWorkspaceStats;
	files: ReverseWorkspaceFileEntry[];
	artifacts: ReverseWorkspaceArtifactRef[];
	reproducibility?: {
		retained_artifacts: string[];
		preserved_at: string;
		baseline_sha256?: string;
	};
}

export interface ReverseFindingsSummary {
	target: {
		name: string;
		format: TargetFormat;
		sha256?: string;
	};
	goal?: string;
	conclusions: Array<{
		id: string;
		conclusion: string;
		method?: string;
		command?: string;
		result?: string;
		reproducibility?: string;
		status?: "verified" | "refuted";
		hypothesisId?: string;
		timestamp: string;
	}>;
	verified_hypotheses: Array<{
		id: string;
		claim: string;
		verificationPlan?: string;
		verifiedBy?: string;
		timestamp: string;
	}>;
	unverified_hypotheses: Array<{
		id: string;
		claim: string;
		verificationPlan?: string;
		timestamp: string;
	}>;
	facts: Array<{
		id: string;
		title?: string;
		locator: string;
		sourceTool: string;
		content: string;
		timestamp: string;
	}>;
	key_takeaways: string[];
}

export interface ExportToWorkspaceOptions {
	workflow: ReverseWorkflowRecord;
	evidenceStore?: EvidenceStore;
	projectDir: string;
	workspaceDir?: string;
	formatType?: "markdown" | "json";
	clean?: boolean;
}

export interface ExportToWorkspaceResult {
	workspace_dir: string;
	relative_workspace_dir: string;
	manifest: ReverseWorkspaceManifest;
	created_files: string[];
	target_info: ReverseWorkspaceTargetInfo;
	stats: ReverseWorkspaceStats;
}

export interface InspectWorkspaceResult {
	exists: boolean;
	workspace_dir: string;
	relative_workspace_dir: string;
	manifest?: ReverseWorkspaceManifest;
	file_count: number;
	subdirs: string[];
	valid: boolean;
	validation_errors?: string[];
}

export interface CleanWorkspaceOptions {
	workspaceDir?: string;
	projectDir: string;
	removeDumpsOnly?: boolean;
	experimentalTargets?: string[];
	includeProtected?: boolean;
	confirmDeleteProtected?: (protectedPaths: string[]) => Promise<boolean>;
}

export interface CleanWorkspaceResult {
	workspace_dir: string;
	removed_files: string[];
	preserved_files: string[];
	protected_files?: string[];
	locked_or_failed_files?: Array<{ path: string; error: string }>;
	reproducibility?: {
		retained_count: number;
		manifest_path: string;
	};
}

export const BLUEPRINT_LAYERS = ["ui_surface", "feature_flow", "interface_contract", "persistence_effect"] as const;
export type BlueprintLayer = (typeof BLUEPRINT_LAYERS)[number];

export const EVIDENCE_CASE_KINDS = ["happy_path", "error_or_deny", "edge_or_empty", "state_transition"] as const;
export type EvidenceCaseKind = (typeof EVIDENCE_CASE_KINDS)[number];

export const BLUEPRINT_ARTIFACT_KINDS = [
	"screenshot",
	"ui_tree",
	"har_or_replay",
	"schema",
	"call_chain",
	"test_vectors",
] as const;
export type BlueprintArtifactKind = (typeof BLUEPRINT_ARTIFACT_KINDS)[number];

export type ReplicationSpecStatus = "complete" | "partial" | "missing" | "invalidated" | "out_of_scope" | "deferred";

export interface ReplicationArtifactAttachment {
	path: string;
	kind?: BlueprintArtifactKind;
	note?: string;
}

export interface ReplicationEvidenceBinding {
	case_kind: EvidenceCaseKind;
	evidence_ids: string[];
	artifact_paths?: string[];
	artifacts?: ReplicationArtifactAttachment[];
	notes?: string;
	updated_at?: string;
}

export interface ReplicationStatusOverride {
	decision: "in_scope" | "out_of_scope" | "deferred";
	reason: string;
	updated_at: string;
}

export interface ReplicationSpecItem {
	id: string;
	feature: string;
	layer: BlueprintLayer;
	target: string;
	title: string;
	description?: string;
	required_cases: EvidenceCaseKind[];
	min_assurance: EvidenceAssuranceLevel;
	required_artifacts?: BlueprintArtifactKind[];
	source_node?: string;
	evidence_bindings: ReplicationEvidenceBinding[];
	status_override?: ReplicationStatusOverride;
	created_at: string;
	updated_at: string;
}

export interface ReplicationLedgerTarget {
	name?: string;
	path?: string;
	format?: TargetFormat;
	sha256?: string;
	version?: string;
}

export interface ReplicationLedgerDocument {
	schema_version: "1.0.0";
	target?: ReplicationLedgerTarget;
	workflow_id?: string;
	goal?: string;
	created_at: string;
	updated_at: string;
	items: ReplicationSpecItem[];
}

export interface ReplicationItemEvaluation {
	id: string;
	feature: string;
	layer: BlueprintLayer;
	target: string;
	title: string;
	status: ReplicationSpecStatus;
	in_scope: boolean;
	min_assurance: EvidenceAssuranceLevel;
	covered_cases: EvidenceCaseKind[];
	missing_cases: EvidenceCaseKind[];
	unmet_assurance_cases: EvidenceCaseKind[];
	missing_artifacts: BlueprintArtifactKind[];
	missing_artifact_paths: string[];
	missing_evidence_ids: string[];
	invalidated_evidence_ids: string[];
	valid_evidence_ids: string[];
	gaps: string[];
}

export interface ReplicationLayerSummary {
	total: number;
	in_scope: number;
	complete: number;
	partial: number;
	missing: number;
	invalidated: number;
	excluded: number;
}

export interface ReplicationLedgerEvaluation {
	evaluated_at: string;
	total_items: number;
	in_scope_items: number;
	complete_items: number;
	partial_items: number;
	missing_items: number;
	invalidated_items: number;
	excluded_items: number;
	readiness_percent: number;
	by_layer: Record<BlueprintLayer, ReplicationLayerSummary>;
	by_feature: Record<string, ReplicationLayerSummary>;
	open_gaps: Array<{ item_id: string; feature: string; layer: BlueprintLayer; target: string; gaps: string[] }>;
	items: ReplicationItemEvaluation[];
}

export interface BlueprintArtifactRecord {
	source_path: string;
	exported_path?: string;
	kind?: BlueprintArtifactKind;
	size_bytes?: number;
	sha256?: string;
	copied: boolean;
	reason?: string;
}

export interface BlueprintManifest {
	schema_version: "1.0.0";
	generated_at: string;
	blueprint_dir: string;
	target?: ReplicationLedgerTarget;
	workflow_id?: string;
	goal?: string;
	readiness_percent: number;
	counts: {
		total_items: number;
		in_scope_items: number;
		complete_items: number;
		partial_items: number;
		missing_items: number;
		invalidated_items: number;
		excluded_items: number;
		unknowns_count: number;
	};
	files: ReverseWorkspaceFileEntry[];
	artifacts: BlueprintArtifactRecord[];
}

export interface ExportBlueprintResult {
	blueprint_dir: string;
	relative_blueprint_dir: string;
	manifest: BlueprintManifest;
	evaluation: ReplicationLedgerEvaluation;
	created_files: string[];
}
