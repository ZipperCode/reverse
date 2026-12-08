import { createHash } from "node:crypto";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import {
	ASSURANCE_LEVEL_RANK,
	type ConclusionEvidence,
	type EvidenceAssuranceLevel,
	type EvidenceRecord,
	type FactEvidence,
	type HypothesisEvidence,
	type UnknownEvidence,
} from "../evidence/contracts";
import type { EvidenceStore } from "../evidence/store";
import { resolveEvidenceLedgerValidity, type CanonicalEvidenceValidity } from "../evidence/validity";
import type { ReverseWorkflowRecord } from "../reverse-workflow/contracts";
import {
	atomicWriteFile,
	assertWithinPath,
	deterministicJsonStringify,
	hashFile,
	hashString,
	redactSecrets,
} from "./atomic";
import {
	BLUEPRINT_LAYERS,
	DEFAULT_WORKSPACE_DIR,
	MAX_REPORT_CHARS,
	MAX_SAFE_ARTIFACT_COPY_BYTES,
	WORKSPACE_FILES,
	type BlueprintArtifactKind,
	type BlueprintArtifactRecord,
	type BlueprintLayer,
	type BlueprintManifest,
	type EvidenceCaseKind,
	type ExportBlueprintResult,
	type ReplicationArtifactAttachment,
	type ReplicationEvidenceBinding,
	type ReplicationItemEvaluation,
	type ReplicationLayerSummary,
	type ReplicationLedgerDocument,
	type ReplicationLedgerEvaluation,
	type ReplicationLedgerTarget,
	type ReplicationSpecItem,
	type ReplicationSpecStatus,
	type ReverseWorkspaceFileEntry,
} from "./contracts";

export interface UpsertSpecItemInput {
	id?: string;
	feature: string;
	layer: BlueprintLayer;
	target: string;
	title: string;
	description?: string;
	required_cases?: EvidenceCaseKind[];
	min_assurance?: EvidenceAssuranceLevel;
	required_artifacts?: BlueprintArtifactKind[];
	source_node?: string;
	replace_bindings?: boolean;
	evidence_bindings?: ReplicationEvidenceBinding[];
}

export interface BindEvidenceInput {
	item_id: string;
	case_kind: EvidenceCaseKind;
	evidence_ids?: string[];
	artifact_paths?: string[];
	artifacts?: ReplicationArtifactAttachment[];
	notes?: string;
}

export interface ReviewSpecItemInput {
	item_id: string;
	decision: "in_scope" | "out_of_scope" | "deferred";
	reason: string;
}

export interface DeriveSpecOptions {
	projectDir: string;
	workspaceDir?: string;
	evidenceStore: EvidenceStore;
	workflow?: ReverseWorkflowRecord | null;
	inputPath?: string;
}

export interface DeriveSpecResult {
	ledger: ReplicationLedgerDocument;
	added_items: ReplicationSpecItem[];
	skipped_existing: number;
}

export interface ExportBlueprintOptions {
	projectDir: string;
	workspaceDir?: string;
	outputDir?: string;
	evidenceStore: EvidenceStore;
	workflow?: ReverseWorkflowRecord | null;
}

export function computeSpecItemId(layer: BlueprintLayer, target: string): string {
	const hash = createHash("sha256").update(`${layer}\0${target.trim()}`).digest("hex");
	return `spec_${hash.slice(0, 16)}`;
}

export function resolveBlueprintDir(projectDir: string, workspaceDir?: string, outputDir?: string): string {
	if (outputDir) {
		return assertWithinPath(projectDir, outputDir);
	}
	const resolvedWorkspace = assertWithinPath(projectDir, workspaceDir || DEFAULT_WORKSPACE_DIR);
	return path.join(resolvedWorkspace, WORKSPACE_FILES.BLUEPRINT_DIR);
}

export function resolveLedgerPath(projectDir: string, workspaceDir?: string): string {
	const resolvedWorkspace = assertWithinPath(projectDir, workspaceDir || DEFAULT_WORKSPACE_DIR);
	return path.join(resolvedWorkspace, WORKSPACE_FILES.BLUEPRINT_LEDGER);
}

function emptyLedger(now = new Date().toISOString()): ReplicationLedgerDocument {
	return {
		schema_version: "1.0.0",
		created_at: now,
		updated_at: now,
		items: [],
	};
}

export async function loadReplicationLedger(
	projectDir: string,
	workspaceDir?: string,
): Promise<ReplicationLedgerDocument> {
	const ledgerPath = resolveLedgerPath(projectDir, workspaceDir);
	try {
		const raw = await fs.readFile(ledgerPath, "utf8");
		const parsed = JSON.parse(raw) as Partial<ReplicationLedgerDocument>;
		if (!parsed || !Array.isArray(parsed.items)) {
			return emptyLedger();
		}
		const now = new Date().toISOString();
		return {
			schema_version: "1.0.0",
			target: parsed.target,
			workflow_id: parsed.workflow_id,
			goal: parsed.goal,
			created_at: parsed.created_at || now,
			updated_at: parsed.updated_at || now,
			items: parsed.items,
		};
	} catch (error) {
		if (error && typeof error === "object" && "code" in error && error.code === "ENOENT") {
			return emptyLedger();
		}
		throw error;
	}
}

export async function saveReplicationLedger(
	projectDir: string,
	ledger: ReplicationLedgerDocument,
	workspaceDir?: string,
): Promise<string> {
	const ledgerPath = resolveLedgerPath(projectDir, workspaceDir);
	const payload: ReplicationLedgerDocument = {
		...ledger,
		schema_version: "1.0.0",
		updated_at: new Date().toISOString(),
	};
	await atomicWriteFile(ledgerPath, deterministicJsonStringify(payload));
	return ledgerPath;
}

function normalizeCases(cases?: EvidenceCaseKind[]): EvidenceCaseKind[] {
	if (!cases || cases.length === 0) return ["happy_path"];
	return Array.from(new Set(cases));
}

function normalizeArtifacts(artifacts?: BlueprintArtifactKind[]): BlueprintArtifactKind[] | undefined {
	if (!artifacts || artifacts.length === 0) return undefined;
	return Array.from(new Set(artifacts));
}

function sanitizeSlug(input: string): string {
	const cleaned = input
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, "-")
		.replace(/^-+|-+$/g, "");
	return cleaned || "general";
}

function defaultMinAssurance(layer: BlueprintLayer): EvidenceAssuranceLevel {
	return layer === "interface_contract" ? "dynamic_call_observation" : "static_candidate";
}

export async function upsertReplicationItems(
	projectDir: string,
	inputs: UpsertSpecItemInput[],
	options?: {
		workspaceDir?: string;
		target?: ReplicationLedgerTarget;
		workflow_id?: string;
		goal?: string;
	},
): Promise<{ ledger: ReplicationLedgerDocument; upserted: ReplicationSpecItem[] }> {
	const ledger = await loadReplicationLedger(projectDir, options?.workspaceDir);
	const now = new Date().toISOString();

	if (options?.target) {
		ledger.target = { ...ledger.target, ...options.target };
	}
	if (options?.workflow_id) {
		ledger.workflow_id = options.workflow_id;
	}
	if (options?.goal) {
		ledger.goal = redactSecrets(options.goal);
	}

	const byId = new Map<string, number>();
	for (let i = 0; i < ledger.items.length; i++) {
		byId.set(ledger.items[i].id, i);
	}

	const upserted: ReplicationSpecItem[] = [];
	for (const input of inputs) {
		const target = input.target.trim();
		const feature = input.feature.trim();
		const title = redactSecrets(input.title.trim());
		if (!target || !feature || !title) {
			throw new Error("Each replication spec item requires non-empty 'feature', 'target', and 'title'.");
		}
		const id = input.id?.trim() || computeSpecItemId(input.layer, target);
		const existingIdx = byId.get(id);
		const existing = existingIdx !== undefined ? ledger.items[existingIdx] : undefined;

		const nextItem: ReplicationSpecItem = {
			id,
			feature,
			layer: input.layer,
			target,
			title,
			description: input.description !== undefined ? redactSecrets(input.description.trim()) : existing?.description,
			required_cases: input.required_cases
				? normalizeCases(input.required_cases)
				: (existing?.required_cases ?? ["happy_path"]),
			min_assurance: input.min_assurance ?? existing?.min_assurance ?? defaultMinAssurance(input.layer),
			required_artifacts:
				input.required_artifacts !== undefined
					? normalizeArtifacts(input.required_artifacts)
					: existing?.required_artifacts,
			source_node: input.source_node ?? existing?.source_node,
			evidence_bindings: input.replace_bindings
				? (input.evidence_bindings ?? [])
				: (existing?.evidence_bindings ?? input.evidence_bindings ?? []),
			status_override: existing?.status_override,
			created_at: existing?.created_at ?? now,
			updated_at: now,
		};

		if (existingIdx !== undefined) {
			ledger.items[existingIdx] = nextItem;
		} else {
			byId.set(id, ledger.items.length);
			ledger.items.push(nextItem);
		}
		upserted.push(nextItem);
	}

	ledger.updated_at = now;
	await saveReplicationLedger(projectDir, ledger, options?.workspaceDir);
	return { ledger, upserted };
}

export async function bindReplicationEvidence(
	projectDir: string,
	evidenceStore: EvidenceStore,
	input: BindEvidenceInput,
	workspaceDir?: string,
): Promise<{ ledger: ReplicationLedgerDocument; item: ReplicationSpecItem }> {
	const ledger = await loadReplicationLedger(projectDir, workspaceDir);
	const item = ledger.items.find(candidate => candidate.id === input.item_id);
	if (!item) {
		throw new Error(`Replication spec item '${input.item_id}' not found in ledger.`);
	}

	const evidenceIds = Array.from(new Set((input.evidence_ids ?? []).map(id => id.trim()).filter(Boolean)));
	const attachments: ReplicationArtifactAttachment[] = [];
	const seenAttachmentKeys = new Set<string>();

	for (const rawPath of input.artifact_paths ?? []) {
		const trimmed = rawPath.trim();
		if (!trimmed) continue;
		const resolved = assertWithinPath(projectDir, trimmed);
		const rel = path.relative(projectDir, resolved);
		if (!seenAttachmentKeys.has(rel)) {
			seenAttachmentKeys.add(rel);
			attachments.push({ path: rel });
		}
	}
	for (const att of input.artifacts ?? []) {
		const trimmed = att.path.trim();
		if (!trimmed) continue;
		const resolved = assertWithinPath(projectDir, trimmed);
		const rel = path.relative(projectDir, resolved);
		if (!seenAttachmentKeys.has(rel)) {
			seenAttachmentKeys.add(rel);
			attachments.push({
				path: rel,
				...(att.kind ? { kind: att.kind } : {}),
				...(att.note ? { note: redactSecrets(att.note.trim()) } : {}),
			});
		}
	}

	if (evidenceIds.length === 0 && attachments.length === 0) {
		throw new Error("Binding requires at least one 'evidence_ids' entry or 'artifact_paths'/'artifacts' entry.");
	}

	// Verify cited evidence IDs exist in EvidenceStore
	const missingEvidence: string[] = [];
	for (const evId of evidenceIds) {
		const rec = await evidenceStore.getRecord(evId);
		if (!rec) {
			missingEvidence.push(evId);
		}
	}
	if (missingEvidence.length > 0) {
		throw new Error(`Cannot bind unknown evidence ID(s): ${missingEvidence.join(", ")}`);
	}

	// Verify cited artifact files exist on disk inside projectDir
	const missingFiles: string[] = [];
	for (const att of attachments) {
		const absPath = assertWithinPath(projectDir, att.path);
		try {
			const stat = await fs.stat(absPath);
			if (!stat.isFile()) {
				missingFiles.push(att.path);
			}
		} catch {
			missingFiles.push(att.path);
		}
	}
	if (missingFiles.length > 0) {
		throw new Error(`Cannot bind missing artifact file(s): ${missingFiles.join(", ")}`);
	}

	const now = new Date().toISOString();
	const existingBinding = item.evidence_bindings.find(b => b.case_kind === input.case_kind);
	if (existingBinding) {
		existingBinding.evidence_ids = Array.from(new Set([...existingBinding.evidence_ids, ...evidenceIds]));
		const mergedArtifacts = new Map<string, ReplicationArtifactAttachment>();
		for (const p of existingBinding.artifact_paths ?? []) {
			mergedArtifacts.set(p, { path: p });
		}
		for (const a of existingBinding.artifacts ?? []) {
			mergedArtifacts.set(a.path, a);
		}
		for (const a of attachments) {
			const prev = mergedArtifacts.get(a.path);
			mergedArtifacts.set(a.path, {
				path: a.path,
				kind: a.kind ?? prev?.kind,
				note: a.note ?? prev?.note,
			});
		}
		const allAttachments = Array.from(mergedArtifacts.values());
		existingBinding.artifacts = allAttachments.length > 0 ? allAttachments : undefined;
		existingBinding.artifact_paths = allAttachments.length > 0 ? allAttachments.map(a => a.path) : undefined;
		if (input.notes) {
			existingBinding.notes = redactSecrets(input.notes.trim());
		}
		existingBinding.updated_at = now;
	} else {
		item.evidence_bindings.push({
			case_kind: input.case_kind,
			evidence_ids: evidenceIds,
			...(attachments.length > 0
				? {
						artifact_paths: attachments.map(a => a.path),
						artifacts: attachments,
					}
				: {}),
			...(input.notes ? { notes: redactSecrets(input.notes.trim()) } : {}),
			updated_at: now,
		});
	}

	item.updated_at = now;
	ledger.updated_at = now;
	await saveReplicationLedger(projectDir, ledger, workspaceDir);
	return { ledger, item };
}

export async function reviewReplicationSpecItem(
	projectDir: string,
	input: ReviewSpecItemInput,
	workspaceDir?: string,
): Promise<{ ledger: ReplicationLedgerDocument; item: ReplicationSpecItem }> {
	const ledger = await loadReplicationLedger(projectDir, workspaceDir);
	const item = ledger.items.find(candidate => candidate.id === input.item_id);
	if (!item) {
		throw new Error(`Replication spec item '${input.item_id}' not found in ledger.`);
	}
	const now = new Date().toISOString();
	item.status_override = {
		decision: input.decision,
		reason: redactSecrets(input.reason.trim() || "operator decision"),
		updated_at: now,
	};
	item.updated_at = now;
	ledger.updated_at = now;
	await saveReplicationLedger(projectDir, ledger, workspaceDir);
	return { ledger, item };
}

function classifyEvidenceToLayer(record: EvidenceRecord): BlueprintLayer {
	const tags = (record.tags ?? []).map(t => t.toLowerCase());
	const sourceTool = record.kind === "fact" ? record.sourceTool.toLowerCase() : "";
	const subject = (record.subject ?? record.context?.subject ?? "").toLowerCase();
	const text = `${subject} ${record.title} ${tags.join(" ")} ${sourceTool}`.toLowerCase();

	if (
		tags.some(t => ["ui", "screen", "page", "layout", "screenshot", "view", "window"].includes(t)) ||
		/\b(ui|screen|page|layout|dialog|modal|window|activity|fragment|css|token)\b/.test(text)
	) {
		return "ui_surface";
	}
	if (
		sourceTool.includes("sqlite") ||
		tags.some(t => ["storage", "db", "sqlite", "cache", "preferences", "persistence"].includes(t)) ||
		/\b(sqlite|database|storage|localstorage|indexeddb|sharedpreferences|config|file_write)\b/.test(text)
	) {
		return "persistence_effect";
	}
	if (
		sourceTool.includes("network") ||
		sourceTool.includes("protocol") ||
		sourceTool.includes("websocket") ||
		sourceTool.includes("pcap") ||
		sourceTool.includes("algorithm") ||
		sourceTool.includes("format") ||
		tags.some(t =>
			["api", "http", "protocol", "ipc", "ws", "websocket", "crypto", "sign", "auth", "jni"].includes(t),
		) ||
		/\b(api|endpoint|http|https|websocket|ipc|rpc|jni|sign|signature|encrypt|token|header|payload)\b/.test(text)
	) {
		return "interface_contract";
	}
	return "feature_flow";
}

function inferFeatureName(record: EvidenceRecord): string {
	const subject = record.subject ?? record.context?.subject;
	if (subject && subject.trim()) return subject.trim();
	if (record.tags && record.tags.length > 0) return record.tags[0].trim();
	return "general";
}

export async function deriveReplicationItems(options: DeriveSpecOptions): Promise<DeriveSpecResult> {
	const { projectDir, workspaceDir, evidenceStore, workflow, inputPath } = options;
	const ledger = await loadReplicationLedger(projectDir, workspaceDir);
	const existingIds = new Set(ledger.items.map(item => item.id));
	const candidates: UpsertSpecItemInput[] = [];
	const candidateIds = new Set<string>();

	const pushCandidate = (candidate: UpsertSpecItemInput) => {
		const id = candidate.id || computeSpecItemId(candidate.layer, candidate.target);
		if (existingIds.has(id) || candidateIds.has(id)) return;
		candidateIds.add(id);
		candidates.push({ ...candidate, id });
	};

	// 1. Derive from workflow metadata & acceptance criteria if present
	if (workflow) {
		if (!ledger.workflow_id) ledger.workflow_id = workflow.id;
		if (!ledger.goal && workflow.goal) ledger.goal = redactSecrets(workflow.goal);
		if (!ledger.target) {
			ledger.target = {
				name: path.basename(workflow.target),
				path: workflow.target,
				format: workflow.format,
				sha256: workflow.target_sha256,
			};
		}
		const acceptance = workflow.metadata?.acceptance;
		if (acceptance && typeof acceptance === "object") {
			for (const criteria of Object.values(acceptance)) {
				if (!Array.isArray(criteria)) continue;
				for (const c of criteria) {
					if (!c || typeof c !== "object" || !c.subject) continue;
					pushCandidate({
						feature: c.subject,
						layer: "feature_flow",
						target: `acceptance:${c.subject}:${c.id}`,
						title: c.title || `Verify ${c.subject}`,
						required_cases: ["happy_path"],
						min_assurance: c.min_assurance ?? "dynamic_call_observation",
						source_node: `workflow:${workflow.id}:step:${c.step_id}`,
					});
				}
			}
		}
	}

	// 2. Derive from explicit JSON inventory input (e.g., javascript_application output or custom graph JSON)
	if (inputPath) {
		const resolvedInput = assertWithinPath(projectDir, inputPath);
		const raw = await fs.readFile(resolvedInput, "utf8");
		const parsed = JSON.parse(raw) as Record<string, unknown>;

		const ipcChannels = Array.isArray(parsed.ipcChannels) ? parsed.ipcChannels : [];
		const seenIpc = new Set<string>();
		for (const entry of ipcChannels) {
			if (!entry || typeof entry !== "object") continue;
			const rec = entry as Record<string, unknown>;
			const channel = typeof rec.channel === "string" ? rec.channel.trim() : "";
			if (!channel || seenIpc.has(channel)) continue;
			seenIpc.add(channel);
			pushCandidate({
				feature: "ipc",
				layer: "interface_contract",
				target: `ipc:${channel}`,
				title: `IPC channel '${channel}' request/response contract`,
				required_cases: ["happy_path", "error_or_deny"],
				min_assurance: "dynamic_call_observation",
				source_node: typeof rec.file === "string" ? `${rec.file}:${rec.line ?? ""}` : undefined,
			});
		}

		const nativeAddons = Array.isArray(parsed.nativeAddons) ? parsed.nativeAddons : [];
		for (const addon of nativeAddons) {
			if (!addon || typeof addon !== "object") continue;
			const rec = addon as Record<string, unknown>;
			const name = typeof rec.name === "string" ? rec.name.trim() : "";
			if (!name) continue;
			pushCandidate({
				feature: "native",
				layer: "interface_contract",
				target: `native:${name}`,
				title: `Native addon '${name}' exported interface & behavior`,
				required_cases: ["happy_path"],
				min_assurance: "static_candidate",
				source_node: typeof rec.path === "string" ? rec.path : undefined,
			});
		}

		const endpoints = Array.isArray(parsed.endpoints) ? parsed.endpoints : [];
		for (const ep of endpoints) {
			if (!ep || typeof ep !== "object") continue;
			const rec = ep as Record<string, unknown>;
			const url = typeof rec.url === "string" ? rec.url.trim() : "";
			if (!url) continue;
			const method = typeof rec.method === "string" ? rec.method.toUpperCase() : "ANY";
			pushCandidate({
				feature: "network",
				layer: "interface_contract",
				target: `${method} ${url}`,
				title: `Endpoint ${method} ${url} contract`,
				required_cases: ["happy_path", "error_or_deny"],
				min_assurance: "dynamic_call_observation",
			});
		}

		const routes = Array.isArray(parsed.routes) ? parsed.routes : [];
		for (const route of routes) {
			const routeStr =
				typeof route === "string"
					? route.trim()
					: route && typeof route === "object" && typeof (route as Record<string, unknown>).path === "string"
						? String((route as Record<string, unknown>).path).trim()
						: "";
			if (!routeStr) continue;
			pushCandidate({
				feature: "ui",
				layer: "ui_surface",
				target: `route:${routeStr}`,
				title: `UI route '${routeStr}' layout and interactive states`,
				required_cases: ["happy_path", "edge_or_empty"],
				min_assurance: "dynamic_call_observation",
				required_artifacts: ["screenshot", "ui_tree"],
			});
		}
	}

	// 3. Derive from existing EvidenceStore records (facts & conclusions with concrete subjects/locators)
	const records = await evidenceStore.getAllRecords();
	const validityMap = resolveEvidenceLedgerValidity(records);
	for (const rec of records) {
		if (rec.kind === "unknown") continue;
		const validity = validityMap.get(rec.id);
		if (validity?.isRefuted || validity?.isStale) continue;

		const layer = classifyEvidenceToLayer(rec);
		const feature = inferFeatureName(rec);
		const targetKey =
			rec.kind === "fact"
				? `${rec.sourceTool}:${rec.locator}`
				: rec.subject
					? `subject:${rec.subject}`
					: `evidence:${rec.id}`;
		const assurance = validity?.assurance ?? rec.context?.assurance ?? defaultMinAssurance(layer);

		pushCandidate({
			feature,
			layer,
			target: targetKey,
			title: rec.title || targetKey,
			required_cases: layer === "interface_contract" ? ["happy_path", "error_or_deny"] : ["happy_path"],
			min_assurance: assurance,
			evidence_bindings:
				rec.kind === "fact" || rec.kind === "conclusion"
					? [
							{
								case_kind: "happy_path",
								evidence_ids: [rec.id],
								updated_at: new Date().toISOString(),
							},
						]
					: [],
		});
	}

	const skippedExisting = ledger.items.length;
	if (candidates.length === 0) {
		return { ledger, added_items: [], skipped_existing: skippedExisting };
	}

	const { ledger: updatedLedger, upserted } = await upsertReplicationItems(projectDir, candidates, {
		workspaceDir,
		target: ledger.target,
		workflow_id: ledger.workflow_id,
		goal: ledger.goal,
	});
	return {
		ledger: updatedLedger,
		added_items: upserted,
		skipped_existing: skippedExisting,
	};
}

function emptyLayerSummary(): ReplicationLayerSummary {
	return {
		total: 0,
		in_scope: 0,
		complete: 0,
		partial: 0,
		missing: 0,
		invalidated: 0,
		excluded: 0,
	};
}

function bumpSummary(summary: ReplicationLayerSummary, status: ReplicationSpecStatus): void {
	summary.total += 1;
	if (status === "out_of_scope" || status === "deferred") {
		summary.excluded += 1;
		return;
	}
	summary.in_scope += 1;
	if (status === "complete") summary.complete += 1;
	else if (status === "partial") summary.partial += 1;
	else if (status === "missing") summary.missing += 1;
	else if (status === "invalidated") summary.invalidated += 1;
}

function effectiveAssuranceRank(record: EvidenceRecord, validity?: CanonicalEvidenceValidity): number {
	const explicit = validity?.assurance ?? record.context?.assurance;
	if (explicit) {
		return ASSURANCE_LEVEL_RANK[explicit] ?? 0;
	}
	if (record.kind === "fact" || (record.kind === "conclusion" && validity?.isValid)) {
		return ASSURANCE_LEVEL_RANK.static_candidate;
	}
	return 0;
}

function inferArtifactKindFromPath(filePath: string): BlueprintArtifactKind | undefined {
	const lower = filePath.toLowerCase();
	if (/\.(png|jpg|jpeg|webp)$/.test(lower)) return "screenshot";
	if (lower.includes("ui-tree") || lower.includes("uitree") || lower.includes("ax-tree") || lower.endsWith(".xml")) {
		return "ui_tree";
	}
	if (lower.endsWith(".har") || lower.endsWith(".mitm") || lower.includes("replay")) return "har_or_replay";
	if (lower.endsWith(".ksy") || lower.includes("schema")) return "schema";
	if (lower.includes("vector") || lower.includes("algo")) return "test_vectors";
	if (lower.includes("trace") || lower.includes("graph") || lower.includes("call")) return "call_chain";
	return undefined;
}

export async function evaluateReplicationLedger(
	ledger: ReplicationLedgerDocument,
	evidenceStore: EvidenceStore,
	projectDir: string,
): Promise<ReplicationLedgerEvaluation> {
	const allRecords = await evidenceStore.getAllRecords();
	const recordMap = new Map<string, EvidenceRecord>();
	for (const rec of allRecords) {
		recordMap.set(rec.id, rec);
	}
	const validityMap = resolveEvidenceLedgerValidity(allRecords);

	const byLayer: Record<BlueprintLayer, ReplicationLayerSummary> = {
		ui_surface: emptyLayerSummary(),
		feature_flow: emptyLayerSummary(),
		interface_contract: emptyLayerSummary(),
		persistence_effect: emptyLayerSummary(),
	};
	const byFeature: Record<string, ReplicationLayerSummary> = {};
	const itemEvaluations: ReplicationItemEvaluation[] = [];
	const openGaps: ReplicationLedgerEvaluation["open_gaps"] = [];

	let inScopeItems = 0;
	let completeItems = 0;
	let partialItems = 0;
	let missingItems = 0;
	let invalidatedItems = 0;
	let excludedItems = 0;

	for (const item of ledger.items) {
		const featureSummary = byFeature[item.feature] ?? (byFeature[item.feature] = emptyLayerSummary());
		const decision = item.status_override?.decision;
		if (decision === "out_of_scope" || decision === "deferred") {
			const status: ReplicationSpecStatus = decision;
			excludedItems += 1;
			bumpSummary(byLayer[item.layer], status);
			bumpSummary(featureSummary, status);
			itemEvaluations.push({
				id: item.id,
				feature: item.feature,
				layer: item.layer,
				target: item.target,
				title: item.title,
				status,
				in_scope: false,
				min_assurance: item.min_assurance,
				covered_cases: [],
				missing_cases: [],
				unmet_assurance_cases: [],
				missing_artifacts: [],
				missing_artifact_paths: [],
				missing_evidence_ids: [],
				invalidated_evidence_ids: [],
				valid_evidence_ids: [],
				gaps: [],
			});
			continue;
		}

		inScopeItems += 1;
		const minRank = ASSURANCE_LEVEL_RANK[item.min_assurance] ?? 1;
		const requiredCases = normalizeCases(item.required_cases);
		const coveredCases: EvidenceCaseKind[] = [];
		const missingCases: EvidenceCaseKind[] = [];
		const unmetAssuranceCases: EvidenceCaseKind[] = [];
		const missingEvidenceIds = new Set<string>();
		const invalidatedEvidenceIds = new Set<string>();
		const validEvidenceIds = new Set<string>();
		const missingArtifactPaths = new Set<string>();
		const presentArtifactKinds = new Set<BlueprintArtifactKind>();
		const gaps: string[] = [];

		// Check all bound artifacts on disk
		for (const binding of item.evidence_bindings) {
			const attachments: ReplicationArtifactAttachment[] =
				binding.artifacts && binding.artifacts.length > 0
					? binding.artifacts
					: (binding.artifact_paths ?? []).map(p => ({ path: p }));
			for (const att of attachments) {
				let exists = false;
				try {
					const absPath = assertWithinPath(projectDir, att.path);
					const st = await fs.stat(absPath);
					exists = st.isFile();
				} catch {
					exists = false;
				}
				if (!exists) {
					missingArtifactPaths.add(att.path);
				} else {
					const kind = att.kind ?? inferArtifactKindFromPath(att.path);
					if (kind) presentArtifactKinds.add(kind);
				}
			}
		}

		// Evaluate every binding's evidence records
		const caseBindings = new Map<EvidenceCaseKind, ReplicationEvidenceBinding[]>();
		for (const binding of item.evidence_bindings) {
			const list = caseBindings.get(binding.case_kind) ?? [];
			list.push(binding);
			caseBindings.set(binding.case_kind, list);

			for (const evId of binding.evidence_ids) {
				const rec = recordMap.get(evId);
				if (!rec) {
					missingEvidenceIds.add(evId);
					continue;
				}
				const validity = validityMap.get(evId);
				if (validity?.isRefuted || validity?.isStale) {
					invalidatedEvidenceIds.add(evId);
					continue;
				}
				if (validity?.isValid) {
					validEvidenceIds.add(evId);
				}
			}
		}

		for (const reqCase of requiredCases) {
			const bindings = caseBindings.get(reqCase) ?? [];
			if (bindings.length === 0) {
				missingCases.push(reqCase);
				gaps.push(`Missing evidence binding for required case '${reqCase}'`);
				continue;
			}
			let hasAnyValid = false;
			let meetsAssurance = false;
			for (const b of bindings) {
				for (const evId of b.evidence_ids) {
					const rec = recordMap.get(evId);
					const validity = rec ? validityMap.get(evId) : undefined;
					if (!rec || !validity?.isValid || validity.isRefuted || validity.isStale) continue;
					hasAnyValid = true;
					if (effectiveAssuranceRank(rec, validity) >= minRank) {
						meetsAssurance = true;
					}
				}
			}
			if (meetsAssurance) {
				coveredCases.push(reqCase);
			} else if (hasAnyValid) {
				unmetAssuranceCases.push(reqCase);
				gaps.push(`Case '${reqCase}' does not reach min_assurance '${item.min_assurance}'`);
			} else {
				missingCases.push(reqCase);
				gaps.push(`Case '${reqCase}' has no valid non-refuted evidence`);
			}
		}

		const missingArtifacts: BlueprintArtifactKind[] = [];
		for (const reqArt of item.required_artifacts ?? []) {
			if (!presentArtifactKinds.has(reqArt)) {
				missingArtifacts.push(reqArt);
				gaps.push(`Missing required artifact kind '${reqArt}'`);
			}
		}

		if (invalidatedEvidenceIds.size > 0) {
			gaps.push(`Bound evidence invalidated/refuted: ${Array.from(invalidatedEvidenceIds).join(", ")}`);
		}
		if (missingEvidenceIds.size > 0) {
			gaps.push(`Bound evidence ID(s) not found in EvidenceStore: ${Array.from(missingEvidenceIds).join(", ")}`);
		}
		if (missingArtifactPaths.size > 0) {
			gaps.push(`Bound artifact file(s) missing on disk: ${Array.from(missingArtifactPaths).join(", ")}`);
		}

		let status: ReplicationSpecStatus;
		if (invalidatedEvidenceIds.size > 0) {
			status = "invalidated";
			invalidatedItems += 1;
		} else if (validEvidenceIds.size === 0 && item.evidence_bindings.length === 0) {
			status = "missing";
			missingItems += 1;
		} else if (
			missingCases.length === 0 &&
			unmetAssuranceCases.length === 0 &&
			missingArtifacts.length === 0 &&
			missingEvidenceIds.size === 0 &&
			missingArtifactPaths.size === 0
		) {
			status = "complete";
			completeItems += 1;
		} else {
			status = "partial";
			partialItems += 1;
		}

		bumpSummary(byLayer[item.layer], status);
		bumpSummary(featureSummary, status);

		if (gaps.length > 0) {
			openGaps.push({
				item_id: item.id,
				feature: item.feature,
				layer: item.layer,
				target: item.target,
				gaps,
			});
		}

		itemEvaluations.push({
			id: item.id,
			feature: item.feature,
			layer: item.layer,
			target: item.target,
			title: item.title,
			status,
			in_scope: true,
			min_assurance: item.min_assurance,
			covered_cases: coveredCases,
			missing_cases: missingCases,
			unmet_assurance_cases: unmetAssuranceCases,
			missing_artifacts: missingArtifacts,
			missing_artifact_paths: Array.from(missingArtifactPaths),
			missing_evidence_ids: Array.from(missingEvidenceIds),
			invalidated_evidence_ids: Array.from(invalidatedEvidenceIds),
			valid_evidence_ids: Array.from(validEvidenceIds),
			gaps,
		});
	}

	const readinessPercent = inScopeItems === 0 ? 0 : Math.round((completeItems / inScopeItems) * 100);

	return {
		evaluated_at: new Date().toISOString(),
		total_items: ledger.items.length,
		in_scope_items: inScopeItems,
		complete_items: completeItems,
		partial_items: partialItems,
		missing_items: missingItems,
		invalidated_items: invalidatedItems,
		excluded_items: excludedItems,
		readiness_percent: readinessPercent,
		by_layer: byLayer,
		by_feature: byFeature,
		open_gaps: openGaps,
		items: itemEvaluations,
	};
}

function formatHydratedEvidenceSummary(record: EvidenceRecord, validity?: CanonicalEvidenceValidity): string {
	const statusTag = validity ? validity.effectiveStatus : record.kind;
	const assurance = validity?.assurance ?? record.context?.assurance;
	const assuranceTag = assurance ? `, assurance=${assurance}` : "";
	if (record.kind === "fact") {
		const f = record as FactEvidence;
		return `- \`${f.id}\` [fact/${statusTag}${assuranceTag}] (${f.sourceTool} @ \`${f.locator}\`): ${redactSecrets(f.content).slice(0, 600)}`;
	}
	if (record.kind === "conclusion") {
		const c = record as ConclusionEvidence;
		return `- \`${c.id}\` [conclusion/${statusTag}${assuranceTag}] (${c.method}): ${redactSecrets(c.conclusion).slice(0, 600)} | Result: ${redactSecrets(c.result).slice(0, 300)}`;
	}
	if (record.kind === "hypothesis") {
		const h = record as HypothesisEvidence;
		return `- \`${h.id}\` [hypothesis/${statusTag}${assuranceTag}]: ${redactSecrets(h.claim).slice(0, 400)}`;
	}
	const u = record as UnknownEvidence;
	return `- \`${u.id}\` [unknown]: ${redactSecrets(u.question).slice(0, 400)}`;
}

function allocateBlueprintArtifactPath(rawPath: string, usedNames: Set<string>): string {
	const base = path.basename(rawPath).replace(/[^a-zA-Z0-9._-]/g, "_") || "artifact";
	const ext = path.extname(base);
	const stem = ext ? base.slice(0, -ext.length) : base;
	let candidate = `artifacts/${base}`;
	let i = 1;
	while (usedNames.has(candidate)) {
		candidate = `artifacts/${stem}_${i}${ext}`;
		i += 1;
	}
	usedNames.add(candidate);
	return candidate;
}

export async function exportReplicationBlueprint(options: ExportBlueprintOptions): Promise<ExportBlueprintResult> {
	const { projectDir, workspaceDir, outputDir, evidenceStore, workflow } = options;
	const ledger = await loadReplicationLedger(projectDir, workspaceDir);
	if (workflow) {
		if (!ledger.workflow_id) ledger.workflow_id = workflow.id;
		if (!ledger.goal && workflow.goal) ledger.goal = redactSecrets(workflow.goal);
		if (!ledger.target) {
			ledger.target = {
				name: path.basename(workflow.target),
				path: workflow.target,
				format: workflow.format,
				sha256: workflow.target_sha256,
			};
		}
	}

	const evaluation = await evaluateReplicationLedger(ledger, evidenceStore, projectDir);
	const allRecords = await evidenceStore.getAllRecords();
	const recordMap = new Map<string, EvidenceRecord>();
	for (const rec of allRecords) {
		recordMap.set(rec.id, rec);
	}
	const validityMap = resolveEvidenceLedgerValidity(allRecords);
	const unknowns = allRecords.filter((r): r is UnknownEvidence => r.kind === "unknown");

	const blueprintDir = resolveBlueprintDir(projectDir, workspaceDir, outputDir);
	const relativeBlueprintDir = path.relative(projectDir, blueprintDir) || ".";
	await fs.mkdir(blueprintDir, { recursive: true });
	for (const sub of ["features", "interfaces", "ui", "persistence", "artifacts"]) {
		await fs.mkdir(path.join(blueprintDir, sub), { recursive: true });
	}

	const createdFiles: string[] = [];
	const fileEntries: ReverseWorkspaceFileEntry[] = [];

	const writeTrackedFile = async (relPath: string, content: string) => {
		const bounded =
			content.length > MAX_REPORT_CHARS ? `${content.slice(0, MAX_REPORT_CHARS)}\n\n...[truncated]\n` : content;
		const fullPath = assertWithinPath(blueprintDir, relPath);
		await atomicWriteFile(fullPath, bounded);
		createdFiles.push(relPath);
		fileEntries.push({
			path: relPath,
			size_bytes: Buffer.byteLength(bounded, "utf8"),
			sha256: hashString(bounded).sha256,
		});
	};

	// Copy small referenced artifacts (<= 1 MiB) and record large files by safe reference
	const artifactRecords: BlueprintArtifactRecord[] = [];
	const seenSourcePaths = new Set<string>();
	const usedExportNames = new Set<string>();
	const exportedPathBySource = new Map<string, string>();

	for (const item of ledger.items) {
		for (const binding of item.evidence_bindings) {
			const attachments: ReplicationArtifactAttachment[] =
				binding.artifacts && binding.artifacts.length > 0
					? binding.artifacts
					: (binding.artifact_paths ?? []).map(p => ({ path: p }));
			for (const att of attachments) {
				if (seenSourcePaths.has(att.path)) continue;
				seenSourcePaths.add(att.path);
				const kind = att.kind ?? inferArtifactKindFromPath(att.path);
				try {
					const absSource = assertWithinPath(projectDir, att.path);
					const stat = await fs.stat(absSource);
					if (!stat.isFile()) {
						artifactRecords.push({
							source_path: att.path,
							kind,
							copied: false,
							reason: "not_a_regular_file",
						});
						continue;
					}
					const hashed = await hashFile(absSource);
					if (stat.size > MAX_SAFE_ARTIFACT_COPY_BYTES) {
						artifactRecords.push({
							source_path: att.path,
							kind,
							size_bytes: stat.size,
							sha256: hashed?.sha256,
							copied: false,
							reason: "exceeds_safe_size_limit",
						});
						continue;
					}
					const destRel = allocateBlueprintArtifactPath(att.path, usedExportNames);
					const destAbs = assertWithinPath(blueprintDir, destRel);
					const rawBytes = await fs.readFile(absSource);
					await atomicWriteFile(destAbs, rawBytes);
					createdFiles.push(destRel);
					fileEntries.push({
						path: destRel,
						size_bytes: stat.size,
						sha256: hashed?.sha256 ?? hashString(rawBytes.toString("base64")).sha256,
					});
					exportedPathBySource.set(att.path, destRel);
					artifactRecords.push({
						source_path: att.path,
						exported_path: destRel,
						kind,
						size_bytes: stat.size,
						sha256: hashed?.sha256,
						copied: true,
					});
				} catch {
					artifactRecords.push({
						source_path: att.path,
						kind,
						copied: false,
						reason: "missing_on_disk",
					});
				}
			}
		}
	}

	const evalById = new Map<string, ReplicationItemEvaluation>();
	for (const ev of evaluation.items) {
		evalById.set(ev.id, ev);
	}

	// Write per-layer structured JSON indexes
	const buildLayerEntries = (layer: BlueprintLayer) =>
		ledger.items
			.filter(item => item.layer === layer)
			.map(item => {
				const itemEval = evalById.get(item.id);
				return {
					id: item.id,
					feature: item.feature,
					target: item.target,
					title: item.title,
					description: item.description,
					status: itemEval?.status ?? "missing",
					min_assurance: item.min_assurance,
					required_cases: item.required_cases,
					source_node: item.source_node,
					gaps: itemEval?.gaps ?? [],
					bindings: item.evidence_bindings.map(b => ({
						case_kind: b.case_kind,
						notes: b.notes,
						artifacts: (b.artifacts ?? (b.artifact_paths ?? []).map(p => ({ path: p }))).map(a => ({
							...a,
							exported_path: exportedPathBySource.get(a.path),
						})),
						evidence: b.evidence_ids.map(id => {
							const rec = recordMap.get(id);
							const val = validityMap.get(id);
							if (!rec) return { id, missing: true };
							return {
								id: rec.id,
								kind: rec.kind,
								title: rec.title,
								status: val?.effectiveStatus ?? rec.kind,
								assurance: val?.assurance ?? rec.context?.assurance,
								...(rec.kind === "fact"
									? { sourceTool: rec.sourceTool, locator: rec.locator, content: redactSecrets(rec.content) }
									: {}),
								...(rec.kind === "conclusion"
									? {
											method: rec.method,
											command: redactSecrets(rec.command),
											result: redactSecrets(rec.result),
											conclusion: redactSecrets(rec.conclusion),
										}
									: {}),
							};
						}),
					})),
				};
			});

	await writeTrackedFile(
		"interfaces/endpoints.json",
		deterministicJsonStringify(buildLayerEntries("interface_contract")),
	);
	await writeTrackedFile("ui/surfaces.json", deterministicJsonStringify(buildLayerEntries("ui_surface")));
	await writeTrackedFile(
		"persistence/storage.json",
		deterministicJsonStringify(buildLayerEntries("persistence_effect")),
	);

	// Write per-feature Markdown dossiers
	const itemsByFeature = new Map<string, ReplicationSpecItem[]>();
	for (const item of ledger.items) {
		const list = itemsByFeature.get(item.feature) ?? [];
		list.push(item);
		itemsByFeature.set(item.feature, list);
	}

	const featureFileIndex: Array<{ feature: string; relPath: string; summary: ReplicationLayerSummary }> = [];
	const usedFeatureSlugs = new Set<string>();
	for (const [feature, items] of itemsByFeature.entries()) {
		let slug = sanitizeSlug(feature);
		let idx = 1;
		while (usedFeatureSlugs.has(slug)) {
			slug = `${sanitizeSlug(feature)}-${idx}`;
			idx += 1;
		}
		usedFeatureSlugs.add(slug);
		const relPath = `features/${slug}.md`;
		const summary = evaluation.by_feature[feature] ?? emptyLayerSummary();
		featureFileIndex.push({ feature, relPath, summary });

		const lines: string[] = [
			`# Feature Blueprint: ${feature}`,
			"",
			`- **In-Scope Items**: ${summary.in_scope}`,
			`- **Complete**: ${summary.complete} | **Partial**: ${summary.partial} | **Missing**: ${summary.missing} | **Invalidated**: ${summary.invalidated}`,
			"",
		];

		for (const layer of BLUEPRINT_LAYERS) {
			const layerItems = items.filter(it => it.layer === layer);
			if (layerItems.length === 0) continue;
			lines.push(`## Layer: \`${layer}\``);
			lines.push("");
			for (const item of layerItems) {
				const ev = evalById.get(item.id);
				lines.push(`### ${item.title} (\`${item.id}\`)`);
				lines.push(`- **Target**: \`${item.target}\``);
				lines.push(`- **Status**: \`${ev?.status ?? "missing"}\` (min assurance: \`${item.min_assurance}\`)`);
				if (item.description) {
					lines.push(`- **Specification**: ${item.description}`);
				}
				if (item.source_node) {
					lines.push(`- **Source Node**: \`${item.source_node}\``);
				}
				if (ev && ev.gaps.length > 0) {
					lines.push(`- **Open Gaps**:`);
					for (const gap of ev.gaps) {
						lines.push(`  - ${gap}`);
					}
				}
				if (item.evidence_bindings.length > 0) {
					lines.push(`- **Bound Evidence**:`);
					for (const b of item.evidence_bindings) {
						lines.push(`  - Case \`${b.case_kind}\`${b.notes ? ` — ${b.notes}` : ""}`);
						for (const evId of b.evidence_ids) {
							const rec = recordMap.get(evId);
							if (rec) {
								lines.push(`    ${formatHydratedEvidenceSummary(rec, validityMap.get(evId))}`);
							} else {
								lines.push(`    - \`${evId}\` [missing from EvidenceStore]`);
							}
						}
						const attachments: ReplicationArtifactAttachment[] =
							b.artifacts ?? (b.artifact_paths ?? []).map(p => ({ path: p }));
						for (const att of attachments) {
							const exported = exportedPathBySource.get(att.path);
							const loc = exported ? `\`../${exported}\` (from \`${att.path}\`)` : `\`${att.path}\``;
							lines.push(
								`    - Artifact${att.kind ? ` [${att.kind}]` : ""}: ${loc}${att.note ? ` — ${att.note}` : ""}`,
							);
						}
					}
				}
				lines.push("");
			}
		}

		await writeTrackedFile(relPath, lines.join("\n"));
	}

	// Write ledger.json snapshot (includes items + evaluation)
	await writeTrackedFile(
		"ledger.json",
		deterministicJsonStringify({
			...ledger,
			evaluation,
		}),
	);

	// Write executive BLUEPRINT.md
	const mdLines: string[] = [
		`# Replication Evidence Blueprint${ledger.target?.name ? `: ${ledger.target.name}` : ""}`,
		"",
		`- **Generated**: ${evaluation.evaluated_at}`,
		...(ledger.target?.path ? [`- **Target Path**: \`${ledger.target.path}\``] : []),
		...(ledger.target?.format ? [`- **Target Format**: \`${ledger.target.format}\``] : []),
		...(ledger.target?.sha256 ? [`- **Target SHA-256**: \`${ledger.target.sha256}\``] : []),
		...(ledger.target?.version ? [`- **Target Version**: \`${ledger.target.version}\``] : []),
		...(ledger.workflow_id ? [`- **Workflow ID**: \`${ledger.workflow_id}\``] : []),
		...(ledger.goal ? [`- **Goal**: ${ledger.goal}`] : []),
		`- **Evidence Readiness**: **${evaluation.readiness_percent}%** (${evaluation.complete_items}/${evaluation.in_scope_items} in-scope items complete)`,
		"",
		"## 1. Coverage Matrix by Layer",
		"",
		"| Layer | In-Scope | Complete | Partial | Missing | Invalidated | Excluded |",
		"| --- | ---: | ---: | ---: | ---: | ---: | ---: |",
	];

	for (const layer of BLUEPRINT_LAYERS) {
		const s = evaluation.by_layer[layer];
		mdLines.push(
			`| \`${layer}\` | ${s.in_scope} | ${s.complete} | ${s.partial} | ${s.missing} | ${s.invalidated} | ${s.excluded} |`,
		);
	}

	mdLines.push("");
	mdLines.push("## 2. Feature Dossiers");
	mdLines.push("");
	if (featureFileIndex.length === 0) {
		mdLines.push("_No specification items registered yet._");
	} else {
		mdLines.push("| Feature | Dossier | In-Scope | Complete | Partial | Missing | Invalidated |");
		mdLines.push("| --- | --- | ---: | ---: | ---: | ---: | ---: |");
		for (const entry of featureFileIndex) {
			mdLines.push(
				`| \`${entry.feature}\` | [${entry.relPath}](${entry.relPath}) | ${entry.summary.in_scope} | ${entry.summary.complete} | ${entry.summary.partial} | ${entry.summary.missing} | ${entry.summary.invalidated} |`,
			);
		}
	}

	mdLines.push("");
	mdLines.push("## 3. Structured Layer Indexes");
	mdLines.push("");
	mdLines.push("- **UI Surfaces**: [ui/surfaces.json](ui/surfaces.json)");
	mdLines.push("- **Interface & Protocol Contracts**: [interfaces/endpoints.json](interfaces/endpoints.json)");
	mdLines.push("- **Persistence & Storage Effects**: [persistence/storage.json](persistence/storage.json)");
	mdLines.push("- **Full Machine-Readable Ledger**: [ledger.json](ledger.json)");

	mdLines.push("");
	mdLines.push("## 4. Open Evidence Gaps");
	mdLines.push("");
	if (evaluation.open_gaps.length === 0) {
		mdLines.push("No open gaps across in-scope specification items.");
	} else {
		for (const gap of evaluation.open_gaps) {
			mdLines.push(`- **\`${gap.item_id}\`** (\`${gap.feature}\` / \`${gap.layer}\` / \`${gap.target}\`):`);
			for (const detail of gap.gaps) {
				mdLines.push(`  - ${detail}`);
			}
		}
	}

	mdLines.push("");
	mdLines.push("## 5. Unresolved Unknowns");
	mdLines.push("");
	if (unknowns.length === 0) {
		mdLines.push("No unresolved unknowns recorded in EvidenceStore.");
	} else {
		for (const u of unknowns) {
			mdLines.push(`- \`${u.id}\`: ${redactSecrets(u.question)}${u.notes ? ` — ${redactSecrets(u.notes)}` : ""}`);
		}
	}

	await writeTrackedFile("BLUEPRINT.md", mdLines.join("\n"));

	// Write manifest.json last
	const manifest: BlueprintManifest = {
		schema_version: "1.0.0",
		generated_at: evaluation.evaluated_at,
		blueprint_dir: relativeBlueprintDir,
		target: ledger.target,
		workflow_id: ledger.workflow_id,
		goal: ledger.goal,
		readiness_percent: evaluation.readiness_percent,
		counts: {
			total_items: evaluation.total_items,
			in_scope_items: evaluation.in_scope_items,
			complete_items: evaluation.complete_items,
			partial_items: evaluation.partial_items,
			missing_items: evaluation.missing_items,
			invalidated_items: evaluation.invalidated_items,
			excluded_items: evaluation.excluded_items,
			unknowns_count: unknowns.length,
		},
		files: fileEntries,
		artifacts: artifactRecords,
	};

	const manifestJson = deterministicJsonStringify(manifest);
	const manifestFullPath = assertWithinPath(blueprintDir, "manifest.json");
	await atomicWriteFile(manifestFullPath, manifestJson);
	createdFiles.push("manifest.json");

	return {
		blueprint_dir: blueprintDir,
		relative_blueprint_dir: relativeBlueprintDir,
		manifest,
		evaluation,
		created_files: createdFiles,
	};
}
