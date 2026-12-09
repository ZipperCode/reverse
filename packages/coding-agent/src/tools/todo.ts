import {
	type TodoAcceptanceTarget,
	type TodoCompletionTransition,
	type TodoEvidenceRecord,
	type TodoExpectedOutcome,
	type TodoFailureRecord,
	type TodoItem,
	type TodoOperation,
	type TodoPhase,
	type TodoStatus,
	type TodoToolDetails,
	todoTaskTargets,
} from "./details/todo";
import { type } from "@reverse/reversetype";
import type { AgentTool, AgentToolContext, AgentToolResult, AgentToolUpdateCallback } from "@reverse/agent";
import { isRecord, prompt } from "@reverse/utils";
import todoDescription from "../prompts/tools/todo.md" with { type: "text" };
import type { ToolSession } from "../sdk";
import type { SessionEntry } from "../session/session-entries";

export type {
	TodoAcceptanceTarget,
	TodoCompletionTransition,
	TodoEvidenceRecord,
	TodoExpectedOutcome,
	TodoFailureRecord,
	TodoItem,
	TodoOperation,
	TodoPhase,
	TodoStatus,
	TodoToolDetails,
};
import { normalizePathLikeInput, resolveToCwd } from "./path-utils";
import { isCanonicalToolName, isMCPToolName, normalizeToolName } from "./builtin-names";

/** Whether an unknown value is a persisted todo phase. */
export function isTodoPhase(value: unknown): value is TodoPhase {
	if (!isRecord(value) || typeof value.name !== "string" || !Array.isArray(value.tasks)) return false;
	return value.tasks.every(
		task =>
			isRecord(task) &&
			typeof task.content === "string" &&
			(task.status === "pending" ||
				task.status === "in_progress" ||
				task.status === "completed" ||
				task.status === "abandoned" ||
				task.status === "blocked"),
	);
}

/**
 * Phases a successful, state-changing `todo` result committed, or undefined
 * for errors and pure `view` reads. A direct call lands these on the branch
 * through its own toolResult entry; a caller that produces no `todo`
 * toolResult (the eval bridge) must persist them itself or the next branch
 * rehydration (resume, rewind, fork, /btw) silently reverts the change.
 */
export function committedTodoPhases(result: AgentToolResult): TodoPhase[] | undefined {
	if (result.isError || !isRecord(result.details)) return undefined;
	const { op, phases } = result.details;
	if (op === "view" || !Array.isArray(phases) || !phases.every(isTodoPhase)) return undefined;
	return phases;
}

// =============================================================================
// Schema
// =============================================================================

const TodoOp = type('"init" | "start" | "done" | "rm" | "drop" | "append" | "block" | "unblock" | "view"');

const TodoAcceptanceTargetSchema = type({
	"kind?": type('"tool_callable"'),
	tool: type("string").atLeastLength(1),
	"action?": type("string"),
	"target?": type("string"),
	"expectedOutcome?": type('"success" | "expected_error"'),
});

const TodoTaskEntrySchema = type("string").or(
	type({
		content: type("string").atLeastLength(1),
		"acceptance?": TodoAcceptanceTargetSchema.or(TodoAcceptanceTargetSchema.array()),
		"fallback_of?": type("string"),
	}),
);

const InitListEntry = type({
	phase: type("string"),
	items: TodoTaskEntrySchema.array().atLeastLength(1),
});

const todoSchema = type({
	op: TodoOp,
	"list?": InitListEntry.array().describe("phases for init"),
	"task?": type("string | string[]").describe("verbatim task content; array targets several (not start)"),
	"phase?": type("string"),
	// No `atLeastLength(1)` here: `items` is only meaningful for `init`/`append`,
	// and both enforce non-empty with op-specific errors. A stray `items: []` on
	// an op that ignores it (e.g. `view`) must not be a hard schema rejection.
	"items?": TodoTaskEntrySchema.array().describe("tasks for flat init or append"),
	"reason?": type("string").describe("blocker note for block"),
	"acceptance?": TodoAcceptanceTargetSchema.or(TodoAcceptanceTargetSchema.array()).describe(
		"immutable tool-callable acceptance requirement(s) for init/append",
	),
	"call_id?": type("string").describe("toolCallId providing verification evidence for done"),
	"call_ids?": type("string").array().describe("toolCallIds providing verification evidence for done"),
	"fallback_of?": type("string").describe("original task content when appending a fallback task"),
});

export type TodoParams = TodoSchema;
type TodoSchema = typeof todoSchema.infer;
/** A single todo op entry (the params object itself). */
type TodoOpEntryValue = TodoParams;
type RawTaskEntry = typeof TodoTaskEntrySchema.infer;

// =============================================================================
// State helpers
// =============================================================================

function findTaskByContent(phases: TodoPhase[], content: string): { task: TodoItem; phase: TodoPhase } | undefined {
	for (const phase of phases) {
		const task = phase.tasks.find(t => t.content === content);
		if (task) return { task, phase };
	}
	return undefined;
}

function findPhaseByName(phases: TodoPhase[], name: string): TodoPhase | undefined {
	return phases.find(phase => phase.name === name);
}

function cloneAcceptanceTarget(target: TodoAcceptanceTarget): TodoAcceptanceTarget {
	const cloned: TodoAcceptanceTarget = { kind: "tool_callable", tool: target.tool };
	if (target.action !== undefined) cloned.action = target.action;
	if (target.target !== undefined) cloned.target = target.target;
	if (target.expectedOutcome !== undefined) cloned.expectedOutcome = target.expectedOutcome;
	return cloned;
}

function cloneEvidenceRecord(record: TodoEvidenceRecord): TodoEvidenceRecord {
	const cloned: TodoEvidenceRecord = {
		toolCallId: record.toolCallId,
		tool: record.tool,
		semanticSuccess: record.semanticSuccess,
	};
	if (record.entryId !== undefined) cloned.entryId = record.entryId;
	if (record.action !== undefined) cloned.action = record.action;
	if (record.target !== undefined) cloned.target = record.target;
	if (record.isError !== undefined) cloned.isError = record.isError;
	if (record.timestamp !== undefined) cloned.timestamp = record.timestamp;
	if (record.generation !== undefined) cloned.generation = record.generation;
	if (record.summary !== undefined) cloned.summary = record.summary;
	return cloned;
}

function cloneFailureRecord(record: TodoFailureRecord): TodoFailureRecord {
	const cloned: TodoFailureRecord = {
		toolCallId: record.toolCallId,
		tool: record.tool,
		reason: record.reason,
	};
	if (record.entryId !== undefined) cloned.entryId = record.entryId;
	if (record.action !== undefined) cloned.action = record.action;
	if (record.target !== undefined) cloned.target = record.target;
	if (record.isReadinessFailure !== undefined) cloned.isReadinessFailure = record.isReadinessFailure;
	if (record.timestamp !== undefined) cloned.timestamp = record.timestamp;
	if (record.generation !== undefined) cloned.generation = record.generation;
	return cloned;
}

/** Deep-clone a single todo item, preserving acceptance, evidence, and failure metadata. */
export function cloneTodoTask(task: TodoItem): TodoItem {
	const cloned: TodoItem = { content: task.content, status: task.status };
	if (task.blocker !== undefined) cloned.blocker = task.blocker;
	if (task.details !== undefined) cloned.details = task.details;
	if (task.notes !== undefined) cloned.notes = [...task.notes];
	if (task.acceptance !== undefined && task.acceptance.length > 0) {
		cloned.acceptance = task.acceptance.map(cloneAcceptanceTarget);
	}
	if (task.evidence !== undefined && task.evidence.length > 0) {
		cloned.evidence = task.evidence.map(cloneEvidenceRecord);
	}
	if (task.unresolvedFailures !== undefined && task.unresolvedFailures.length > 0) {
		cloned.unresolvedFailures = task.unresolvedFailures.map(cloneFailureRecord);
	}
	if (task.fallbackOf !== undefined) cloned.fallbackOf = task.fallbackOf;
	if (task.generation !== undefined) cloned.generation = task.generation;
	return cloned;
}

/** Deep-clone todo phases, preserving all task metadata. */
export function cloneTodoPhases(phases: readonly TodoPhase[]): TodoPhase[] {
	return phases.map(phase => ({ name: phase.name, tasks: phase.tasks.map(cloneTodoTask) }));
}

const clonePhases = cloneTodoPhases;

function todoTransitionKey(phase: string, content: string): string {
	return `${phase}\u0000${content}`;
}

function getCompletionTransitions(previous: TodoPhase[], updated: TodoPhase[]): TodoCompletionTransition[] {
	const previousStatuses = new Map<string, TodoStatus>();
	for (const phase of previous) {
		for (const task of phase.tasks) {
			previousStatuses.set(todoTransitionKey(phase.name, task.content), task.status);
		}
	}

	const transitions: TodoCompletionTransition[] = [];
	for (const phase of updated) {
		for (const task of phase.tasks) {
			if (task.status !== "completed") continue;
			const previousStatus = previousStatuses.get(todoTransitionKey(phase.name, task.content));
			if (previousStatus && previousStatus !== "completed") {
				transitions.push({ phase: phase.name, content: task.content });
			}
		}
	}
	return transitions;
}

function normalizeInProgressTask(phases: TodoPhase[]): void {
	const orderedTasks = phases.flatMap(phase => phase.tasks);
	if (orderedTasks.length === 0) return;

	const inProgressTasks = orderedTasks.filter(task => task.status === "in_progress");
	if (inProgressTasks.length > 1) {
		for (const task of inProgressTasks.slice(1)) {
			task.status = "pending";
		}
	}

	if (inProgressTasks.length > 0) return;

	const firstPendingTask = orderedTasks.find(task => task.status === "pending");
	if (firstPendingTask) firstPendingTask.status = "in_progress";
}

/** Return the active todo task, preferring an in-progress item over the first pending item. */
export function nextActionableTask(phases: readonly TodoPhase[]): TodoItem | undefined {
	let firstPending: TodoItem | undefined;
	for (const phase of phases) {
		for (const task of phase.tasks) {
			if (task.status === "in_progress") return task;
			if (!firstPending && task.status === "pending") firstPending = task;
		}
	}
	return firstPending;
}

export const USER_TODO_EDIT_CUSTOM_TYPE = "user_todo_edit";

/** Durable canonical todo snapshot emitted when tool execution updates active-task failure/evidence state. */
export const TODO_EXECUTION_SNAPSHOT_CUSTOM_TYPE = "todo_execution_snapshot";

export const TODO_HUD_STATE_CUSTOM_TYPE = "todo_hud_state";

export type TodoHudVisibility = "dismissed" | "revealed";

export interface TodoSnapshotIdentity {
	sourceEntryId: string;
	fingerprint: string;
}

export interface TodoHudStateEntryData extends TodoSnapshotIdentity {
	visibility: TodoHudVisibility;
}

function todoPhasesFingerprint(phases: readonly TodoPhase[]): string {
	return JSON.stringify(
		phases.map(phase => ({
			name: phase.name,
			tasks: phase.tasks.map(task => {
				const out: Record<string, unknown> = { content: task.content, status: task.status };
				if (task.blocker !== undefined) out.blocker = task.blocker;
				if (task.acceptance !== undefined && task.acceptance.length > 0) out.acceptance = task.acceptance;
				if (task.evidence !== undefined && task.evidence.length > 0) out.evidence = task.evidence;
				if (task.unresolvedFailures !== undefined && task.unresolvedFailures.length > 0) {
					out.unresolvedFailures = task.unresolvedFailures;
				}
				if (task.fallbackOf !== undefined) out.fallbackOf = task.fallbackOf;
				if (task.generation !== undefined) out.generation = task.generation;
				return out;
			}),
		})),
	);
}

/** Snapshots saved before the `blocked` status was removed read back with those tasks `pending`. */
function withoutBlocked(phases: TodoPhase[]): TodoPhase[] {
	return phases.map(phase => ({
		name: phase.name,
		tasks: phase.tasks.map(task => {
			const status: string = task.status;
			return status === "blocked" ? { content: task.content, status: "pending" } : task;
		}),
	}));
}

function canonicalTodoPhases(entry: SessionEntry): TodoPhase[] | undefined {
	if (
		entry.type === "custom" &&
		(entry.customType === USER_TODO_EDIT_CUSTOM_TYPE || entry.customType === TODO_EXECUTION_SNAPSHOT_CUSTOM_TYPE)
	) {
		const phases = (entry.data as { phases?: unknown } | undefined)?.phases;
		return Array.isArray(phases) ? withoutBlocked(phases as TodoPhase[]) : undefined;
	}
	if (entry.type !== "message") return undefined;
	const message = entry.message as {
		role?: string;
		toolName?: string;
		details?: { op?: unknown; phases?: unknown };
		isError?: boolean;
	};
	if (message.role !== "toolResult" || message.toolName !== "todo" || message.isError) return undefined;
	if (message.details?.op === "view") return undefined;
	const phases = message.details?.phases;
	return Array.isArray(phases) ? withoutBlocked(phases as TodoPhase[]) : undefined;
}

/** Identify the latest durable canonical todo snapshot on the active branch. */
export function getLatestTodoSnapshotIdentity(entries: SessionEntry[]): TodoSnapshotIdentity | undefined {
	let latest: TodoPhase[] | undefined;
	let sourceEntryId: string | undefined;
	for (let i = entries.length - 1; i >= 0; i--) {
		const phases = canonicalTodoPhases(entries[i]);
		if (phases) {
			latest = phases;
			sourceEntryId = entries[i].id;
			break;
		}
	}
	if (!latest || !sourceEntryId) return undefined;
	return { sourceEntryId, fingerprint: todoPhasesFingerprint(latest) };
}

/** Return the persisted HUD choice only when it targets the current canonical snapshot exactly. */
export function getTodoHudVisibility(
	entries: SessionEntry[],
	phases: readonly TodoPhase[],
): TodoHudVisibility | undefined {
	const snapshot = getLatestTodoSnapshotIdentity(entries);
	if (!snapshot || snapshot.fingerprint !== todoPhasesFingerprint(phases)) return undefined;
	for (let i = entries.length - 1; i >= 0; i--) {
		const entry = entries[i];
		if (entry.type !== "custom" || entry.customType !== TODO_HUD_STATE_CUSTOM_TYPE) continue;
		const data = entry.data as Partial<TodoHudStateEntryData> | undefined;
		if (
			data?.sourceEntryId === snapshot.sourceEntryId &&
			data.fingerprint === snapshot.fingerprint &&
			(data.visibility === "dismissed" || data.visibility === "revealed")
		) {
			return data.visibility;
		}
	}
	return undefined;
}

/** Build persisted HUD metadata only for phases matching the latest durable canonical snapshot. */
export function createTodoHudStateData(
	entries: SessionEntry[],
	phases: readonly TodoPhase[],
	visibility: TodoHudVisibility,
): TodoHudStateEntryData | undefined {
	const snapshot = getLatestTodoSnapshotIdentity(entries);
	if (!snapshot || snapshot.fingerprint !== todoPhasesFingerprint(phases)) return undefined;
	return { ...snapshot, visibility };
}

export function getLatestTodoPhasesFromEntries(entries: SessionEntry[]): TodoPhase[] {
	for (let i = entries.length - 1; i >= 0; i--) {
		const phases = canonicalTodoPhases(entries[i]);
		if (phases) return clonePhases(phases);
	}
	return [];
}

function resolveTaskOrError(
	phases: TodoPhase[],
	content: string | undefined,
	errors: string[],
): { task: TodoItem; phase: TodoPhase } | undefined {
	if (!content) {
		errors.push("Missing task content");
		return undefined;
	}
	const hit = findTaskByContent(phases, content);
	if (!hit) {
		if (/^task-\d+$/.test(content)) {
			errors.push(
				`Task "${content}" not found. Tasks are referenced by content, not by IDs — pass the task's full text from the previous result.`,
			);
		} else {
			const totalTasks = phases.reduce((sum, phase) => sum + phase.tasks.length, 0);
			const hint = totalTasks === 0 ? " (todo list is empty — was it replaced or not yet created?)" : "";
			errors.push(`Task "${content}" not found${hint}`);
		}
	}
	return hit;
}

/** Resolve every targeted task, recording one error per missing content. */
function resolveTasksOrError(
	phases: TodoPhase[],
	contents: string[],
	errors: string[],
): { task: TodoItem; phase: TodoPhase }[] {
	const hits: { task: TodoItem; phase: TodoPhase }[] = [];
	for (const content of contents) {
		const hit = resolveTaskOrError(phases, content, errors);
		if (hit) hits.push(hit);
	}
	return hits;
}

function resolvePhaseOrError(phases: TodoPhase[], name: string | undefined, errors: string[]): TodoPhase | undefined {
	if (!name) {
		errors.push("Missing phase name");
		return undefined;
	}
	const phase = findPhaseByName(phases, name);
	if (!phase) errors.push(`Phase "${name}" not found`);
	return phase;
}

/** The tasks `done`/`drop`/`rm` name: `task`, else `items` (the list models pass alongside), as contents. */
function namedTaskContents(phases: TodoPhase[], entry: TodoOpEntryValue): string[] {
	const contents = todoTaskTargets(phases, entry.task);
	if (contents.length > 0) return contents;
	return (entry.items ?? []).map(item => (typeof item === "string" ? item : item.content));
}

function getTaskTargets(phases: TodoPhase[], entry: TodoOpEntryValue, errors: string[]): TodoItem[] {
	const contents = namedTaskContents(phases, entry);
	if (contents.length > 0) return resolveTasksOrError(phases, contents, errors).map(hit => hit.task);
	if (entry.phase) {
		const phase = resolvePhaseOrError(phases, entry.phase, errors);
		return phase ? [...phase.tasks] : [];
	}
	errors.push(`${entry.op} needs a task, items or a phase`);
	return [];
}

// =============================================================================
// Semantic Tool Outcome & Evidence Evaluation
// =============================================================================

export interface ObservedToolExecutionResult {
	toolCallId: string;
	entryId?: string;
	toolName: string;
	effectiveToolName: string;
	action?: string;
	target?: string;
	args?: Record<string, unknown>;
	details?: unknown;
	isError: boolean;
	semanticSuccess: boolean;
	isReadinessFailure: boolean;
	ignored?: boolean;
	failureReason?: string;
	timestamp?: number;
	generation: number;
	activeTaskContent?: string;
}

const stripXdPrefix = (name: string): string => name.replace(/^xd:\/\//i, "");
function normalizeAcceptanceToolName(raw: string): string {
	const stripped = stripXdPrefix(raw.trim());
	const direct = normalizeToolName(stripped);
	if (direct !== stripped) return direct;
	if (stripped.startsWith("_")) {
		const unprefixed = stripped.slice(1);
		const normalizedUnprefixed = normalizeToolName(unprefixed);
		if (isCanonicalToolName(normalizedUnprefixed) || isMCPToolName(unprefixed)) {
			return normalizedUnprefixed;
		}
	}
	return stripped;
}
function extractActionFromRecord(rec: Record<string, unknown> | undefined): string | undefined {
	if (!rec) return undefined;
	for (const key of ["action", "mode", "op", "operation", "command"]) {
		const val = rec[key];
		if (typeof val === "string" && val.trim().length > 0) return val.trim();
	}
	return undefined;
}

function extractTargetFromRecord(rec: Record<string, unknown> | undefined): string | undefined {
	if (!rec) return undefined;
	for (const key of ["target", "path", "targetPath", "capability", "id", "binary", "file", "package"]) {
		const val = rec[key];
		if (typeof val === "string" && val.trim().length > 0) return val.trim();
	}
	return undefined;
}

/**
 * Evaluate whether a tool call succeeded semantically, unwrapping `xd://` device
 * dispatch metadata (`details.xdev`) and checking structured readiness fields.
 */
export function evaluateToolSemanticOutcome(
	rawToolName: string,
	details: unknown,
	isError?: boolean,
	rawArgs?: unknown,
	useless?: boolean,
): {
	effectiveToolName: string;
	action?: string;
	target?: string;
	effectiveArgs?: Record<string, unknown>;
	semanticSuccess: boolean;
	isReadinessFailure: boolean;
	ignored?: boolean;
	failureReason?: string;
} {
	const outerArgs = isRecord(rawArgs) ? rawArgs : undefined;
	const detailsRec = isRecord(details) ? details : undefined;
	const toolCommands =
		detailsRec && Array.isArray(detailsRec.toolCommands)
			? detailsRec.toolCommands.filter((entry): entry is Record<string, unknown> => isRecord(entry))
			: undefined;
	const primaryCommand = toolCommands?.find(entry => entry.mode !== "help") ?? toolCommands?.[0];
	const xdev = detailsRec && isRecord(detailsRec.xdev) ? detailsRec.xdev : undefined;

	// `read xd://<tool>` / `read xd://` are documentation or listing reads, never executions:
	// counting them would let a docs lookup satisfy a tool-callable acceptance criterion.
	if (
		rawToolName === "read" &&
		outerArgs &&
		typeof outerArgs.path === "string" &&
		outerArgs.path.startsWith("xd://")
	) {
		return { effectiveToolName: "read", semanticSuccess: true, isReadinessFailure: false, ignored: true };
	}

	// Pending async acks (a background job/service that merely started) are not verification:
	// only a settled execution may bind evidence or record a capability failure.
	if (detailsRec) {
		const asyncState = isRecord(detailsRec.async) ? detailsRec.async.state : undefined;
		if (asyncState === "running" || asyncState === "queued" || asyncState === "starting") {
			return {
				effectiveToolName: stripXdPrefix(rawToolName),
				semanticSuccess: true,
				isReadinessFailure: false,
				ignored: true,
			};
		}
		const serviceState = isRecord(detailsRec.service) ? detailsRec.service.state : undefined;
		if (serviceState === "starting" || serviceState === "stopping") {
			return {
				effectiveToolName: stripXdPrefix(rawToolName),
				semanticSuccess: true,
				isReadinessFailure: false,
				ignored: true,
			};
		}
	}

	// Help lookups via tool-command `--help` or `write xd://<tool>` with `?` are documentation reads, not executions.
	if (primaryCommand && primaryCommand.mode === "help") {
		const helpTool =
			typeof primaryCommand.tool === "string" ? stripXdPrefix(primaryCommand.tool) : stripXdPrefix(rawToolName);
		return {
			effectiveToolName: helpTool,
			semanticSuccess: true,
			isReadinessFailure: false,
			ignored: true,
		};
	}
	if (xdev && xdev.mode === "help") {
		const helpTool = typeof xdev.tool === "string" ? stripXdPrefix(xdev.tool) : stripXdPrefix(rawToolName);
		return {
			effectiveToolName: helpTool,
			semanticSuccess: true,
			isReadinessFailure: false,
			ignored: true,
		};
	}

	// WaitPollGuard no-op bash / unchanged agent:// read redirects are neither capability failures nor smoke proofs.
	if (
		detailsRec &&
		(detailsRec.unexecuted === true ||
			(isRecord(detailsRec.waitPollGuard) && detailsRec.waitPollGuard.intercepted === true) ||
			useless === true)
	) {
		return {
			effectiveToolName: stripXdPrefix(rawToolName),
			semanticSuccess: !isError,
			isReadinessFailure: false,
			ignored: true,
		};
	}

	let effectiveToolName = stripXdPrefix(rawToolName);
	let effectiveArgs = outerArgs;
	if (primaryCommand && typeof primaryCommand.tool === "string" && primaryCommand.tool.trim().length > 0) {
		effectiveToolName = stripXdPrefix(primaryCommand.tool.trim());
		effectiveArgs = isRecord(primaryCommand.args) ? primaryCommand.args : undefined;
	} else if (xdev && typeof xdev.tool === "string" && xdev.tool.trim().length > 0) {
		effectiveToolName = stripXdPrefix(xdev.tool.trim());
		effectiveArgs = isRecord(xdev.args) ? xdev.args : undefined;
	} else if (
		(rawToolName === "write" || rawToolName === "read") &&
		outerArgs &&
		typeof outerArgs.path === "string" &&
		outerArgs.path.startsWith("xd://")
	) {
		const targetDevice = stripXdPrefix(outerArgs.path).split(/[/?#]/)[0]?.trim();
		if (targetDevice) {
			effectiveToolName = targetDevice;
			if (typeof outerArgs.content === "string") {
				const trimmedContent = outerArgs.content.trim();
				if (trimmedContent === "?" || trimmedContent === "help" || trimmedContent === "--help") {
					return {
						effectiveToolName,
						semanticSuccess: true,
						isReadinessFailure: false,
						ignored: true,
					};
				}
				try {
					const parsed = JSON.parse(trimmedContent);
					if (isRecord(parsed)) effectiveArgs = parsed;
				} catch {
					// Keep outerArgs if content is not valid JSON.
				}
			}
		}
	}

	const innerDetails =
		primaryCommand && "inner" in primaryCommand && isRecord(primaryCommand.inner)
			? primaryCommand.inner
			: xdev && "inner" in xdev && isRecord(xdev.inner)
				? xdev.inner
				: detailsRec;
	const action = extractActionFromRecord(effectiveArgs) ?? extractActionFromRecord(innerDetails);
	const target = extractTargetFromRecord(effectiveArgs) ?? extractTargetFromRecord(innerDetails);
	const effectiveIsError = Boolean(
		isError || (primaryCommand && typeof primaryCommand.exitCode === "number" && primaryCommand.exitCode !== 0),
	);

	if (effectiveIsError) {
		const errReason =
			(innerDetails && typeof innerDetails.reason === "string" && innerDetails.reason) ||
			(innerDetails && typeof innerDetails.error === "string" && innerDetails.error) ||
			"tool execution error";
		const isReadiness =
			Boolean(innerDetails && innerDetails.deterministicFailure === true) ||
			Boolean(innerDetails && innerDetails.status === "blocked_prerequisite") ||
			Boolean(innerDetails && innerDetails.status === "missing_dependency");
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: isReadiness,
			failureReason: errReason,
		};
	}

	if (!innerDetails) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: true,
			isReadinessFailure: false,
		};
	}

	if (
		innerDetails.status === "missing_dependency" ||
		innerDetails.status === "blocked_prerequisite" ||
		innerDetails.deterministicFailure === true
	) {
		const reason =
			(typeof innerDetails.reason === "string" && innerDetails.reason) ||
			(typeof innerDetails.error === "string" && innerDetails.error) ||
			String(innerDetails.status ?? "missing dependency");
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: reason,
		};
	}

	if (innerDetails.installed === false) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "tool not installed / not available (installed: false)",
		};
	}

	if (innerDetails.available === false) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "tool/service not available (available: false)",
		};
	}

	if (innerDetails.canStart === false) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "tool prerequisite missing (canStart: false)",
		};
	}

	// Probe-only readiness: an explicit `status`/`resolve`/`get` probe reporting ready:false is
	// an availability verdict; an ordinary call that merely carries `ready` is not.
	if (innerDetails.ready === false && (action === "status" || action === "resolve" || action === "get")) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "tool/environment not ready (ready: false)",
		};
	}

	// `elf_inspect` status probe reports `lief.available: false` when LIEF is missing.
	if (
		(effectiveToolName === "elf_inspect" || action === "status") &&
		isRecord(innerDetails.lief) &&
		innerDetails.lief.available === false
	) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "LIEF not available (lief.available: false)",
		};
	}

	// `reverse_capability` resolve/get reports capability status in `details.capability` or `details.capabilities`.
	if (effectiveToolName === "reverse_capability" && (action === "resolve" || action === "get")) {
		const singleCap = isRecord(innerDetails.capability) ? innerDetails.capability : undefined;
		const capsList = Array.isArray(innerDetails.capabilities) ? innerDetails.capabilities.filter(isRecord) : [];
		const evaluatedCaps = singleCap ? [singleCap] : target ? capsList : [];
		for (const cap of evaluatedCaps) {
			if (cap.ready === false || cap.status === "missing") {
				const capId = typeof cap.id === "string" ? cap.id : (target ?? "capability");
				return {
					effectiveToolName,
					action,
					target: typeof cap.id === "string" ? cap.id : target,
					effectiveArgs,
					semanticSuccess: false,
					isReadinessFailure: true,
					failureReason: `capability '${capId}' not ready (status: ${String(cap.status ?? "missing")}, ready: false)`,
				};
			}
		}
	}

	if (isRecord(innerDetails.dependency) && innerDetails.dependency.available === false) {
		return {
			effectiveToolName,
			action,
			target,
			effectiveArgs,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "required dependency not available (dependency.available: false)",
		};
	}

	return {
		effectiveToolName,
		action,
		target,
		effectiveArgs,
		semanticSuccess: true,
		isReadinessFailure: false,
	};
}

/** Max generation across all tasks in `phases` (0 when empty). */
export function maxTodoGeneration(phases: readonly TodoPhase[]): number {
	let max = 0;
	for (const phase of phases) {
		for (const task of phase.tasks) {
			if (typeof task.generation === "number" && task.generation > max) {
				max = task.generation;
			}
		}
	}
	return max;
}

/** `customType` of the async-result delivery follow-up (stable wire string). */
const ASYNC_RESULT_CUSTOM_TYPE = "async-result";
const TOOL_EXECUTION_START_CUSTOM_TYPE = "tool_execution_start";

interface PendingAsyncCall {
	callId: string;
	toolName: string;
	generation: number;
}

/**
 * Settle a background job's reported state into a verification outcome.
 *
 * A bash job body re-enters the failure path on a non-zero exit, so
 * `status: "completed"` already means exit 0 and BashToolDetails only carries
 * `exitCode` when it is non-zero; a completed bash job therefore needs no
 * separate exit code to count as verified. An explicitly reported non-zero
 * code still fails, so a settled snapshot can never be read as success.
 */
function settledAsyncOutcome(job: Record<string, unknown>): {
	settled: boolean;
	semanticSuccess: boolean;
	reason?: string;
} {
	const status = typeof job.status === "string" ? job.status : undefined;
	if (status !== "completed" && status !== "failed" && status !== "cancelled") {
		return { settled: false, semanticSuccess: false };
	}
	const exitCode = typeof job.exitCode === "number" ? job.exitCode : undefined;
	if (status !== "completed") return { settled: true, semanticSuccess: false, reason: `job ${status}` };
	if (exitCode !== undefined && exitCode !== 0) {
		return { settled: true, semanticSuccess: false, reason: `job exited with code ${exitCode}` };
	}
	return { settled: true, semanticSuccess: true };
}

/**
 * Extract observed tool executions from branch entries in chronological order.
 *
 * The plan generation and active task are those in force when the call was
 * DISPATCHED, never when its result happened to be persisted: a result entry
 * can land after a later `todo` mutation. Executions captured live carry a
 * `todo_execution_snapshot` entry whose recorded generation/attribution wins
 * over whatever the replayed result would infer.
 */
export function extractBranchToolExecutions(entries: readonly SessionEntry[]): ObservedToolExecutionResult[] {
	const callArgsById = new Map<string, { toolName: string; args?: Record<string, unknown>; generation: number }>();
	const startedGenerationByCallId = new Map<string, number>();
	const pendingAsyncByJobId = new Map<string, PendingAsyncCall>();
	const results: ObservedToolExecutionResult[] = [];
	const seenCallIds = new Set<string>();
	let generation = 0;

	const upsert = (observed: ObservedToolExecutionResult, authoritative?: ObservedToolExecutionResult): void => {
		const existingIdx = seenCallIds.has(observed.toolCallId)
			? results.findIndex(r => r.toolCallId === observed.toolCallId)
			: -1;
		const prior = existingIdx === -1 ? undefined : results[existingIdx];
		const merged: ObservedToolExecutionResult = {
			...observed,
			generation: authoritative?.generation ?? prior?.generation ?? observed.generation,
		};
		const active = authoritative?.activeTaskContent ?? prior?.activeTaskContent;
		if (active !== undefined) merged.activeTaskContent = active;
		if (prior) {
			results[existingIdx] = merged;
		} else {
			seenCallIds.add(observed.toolCallId);
			results.push(merged);
		}
	};

	for (const entry of entries) {
		if (entry.type === "custom" || entry.type === "custom_message") {
			// Todo snapshots/edits are appended as `custom` entries; a delivery follow-up
			// (`async-result`) is persisted as a `custom_message` entry, so both carriers count.
			const rawPayload: unknown = entry.type === "custom" ? entry.data : entry.details;
			const data = isRecord(rawPayload) ? rawPayload : undefined;
			const customType = entry.customType;
			if (customType === USER_TODO_EDIT_CUSTOM_TYPE || customType === TODO_EXECUTION_SNAPSHOT_CUSTOM_TYPE) {
				const phases = data?.phases;
				if (Array.isArray(phases) && phases.every(isTodoPhase)) {
					const maxGen = maxTodoGeneration(phases);
					if (maxGen > generation) generation = maxGen;
				}
				if (customType === TODO_EXECUTION_SNAPSHOT_CUSTOM_TYPE && isRecord(data?.execution)) {
					const exec = data.execution as unknown as ObservedToolExecutionResult;
					if (typeof exec.toolCallId === "string" && typeof exec.effectiveToolName === "string") {
						upsert({ ...exec }, exec);
					}
				}
				continue;
			}
			if (customType === ASYNC_RESULT_CUSTOM_TYPE && Array.isArray(data?.jobs)) {
				// Delivery frame: settle the originating call from the reported job state, exactly as a
				// `wait` snapshot would. A completed bash job already implies exit 0 (non-zero re-enters
				// the job's failure path), so the frame need not repeat the code.
				for (const job of data.jobs) {
					if (!isRecord(job)) continue;
					const jobId =
						typeof job.jobId === "string" ? job.jobId : typeof job.id === "string" ? job.id : undefined;
					if (!jobId) continue;
					const pending = pendingAsyncByJobId.get(jobId);
					if (!pending || seenCallIds.has(pending.callId)) continue;
					const settled = settledAsyncOutcome(job);
					if (!settled.settled) continue;
					const baseMeta = callArgsById.get(pending.callId);
					const baseOutcome = evaluateToolSemanticOutcome(
						pending.toolName,
						undefined,
						!settled.semanticSuccess,
						baseMeta?.args,
					);
					upsert({
						toolCallId: pending.callId,
						entryId: entry.id,
						toolName: pending.toolName,
						effectiveToolName: baseOutcome.effectiveToolName,
						action: baseOutcome.action,
						target: baseOutcome.target,
						args: baseOutcome.effectiveArgs,
						details: job,
						isError: !settled.semanticSuccess,
						semanticSuccess: settled.semanticSuccess,
						isReadinessFailure: false,
						failureReason: settled.reason,
						generation: pending.generation,
					});
					pendingAsyncByJobId.delete(jobId);
				}
				continue;
			}
			if (customType === TOOL_EXECUTION_START_CUSTOM_TYPE && isRecord(data) && typeof data.toolCallId === "string") {
				startedGenerationByCallId.set(data.toolCallId, generation);
				const callMeta = callArgsById.get(data.toolCallId);
				if (callMeta) callMeta.generation = generation;
				continue;
			}
			continue;
		}
		if (entry.type !== "message") continue;
		const msg = entry.message as {
			role?: string;
			content?: unknown;
			toolCallId?: string;
			toolName?: string;
			details?: unknown;
			isError?: boolean;
			useless?: boolean;
			timestamp?: number;
		};
		if (msg.role === "assistant" && Array.isArray(msg.content)) {
			for (const block of msg.content) {
				if (!isRecord(block) || block.type !== "toolCall" || typeof block.id !== "string") continue;
				const name = typeof block.name === "string" ? block.name : "";
				const args = isRecord(block.arguments) ? block.arguments : undefined;
				callArgsById.set(block.id, {
					toolName: name,
					args,
					generation: startedGenerationByCallId.get(block.id) ?? generation,
				});
			}
			continue;
		}
		if (msg.role !== "toolResult" || typeof msg.toolName !== "string") continue;
		if (msg.toolName === "todo") {
			if (!msg.isError && isRecord(msg.details)) {
				const phases = msg.details.phases;
				if (Array.isArray(phases) && phases.every(isTodoPhase)) {
					const maxGen = maxTodoGeneration(phases);
					if (maxGen > generation) generation = maxGen;
				}
			}
			continue;
		}
		const callId = typeof msg.toolCallId === "string" ? msg.toolCallId : entry.id;
		const callMeta = callArgsById.get(callId);
		const dispatchGeneration = callMeta?.generation ?? generation;
		const detailsRec = isRecord(msg.details) ? msg.details : undefined;

		// A background-job start ack only reserves the originating call; it is never evidence.
		if (detailsRec && isRecord(detailsRec.async)) {
			const jobId = typeof detailsRec.async.jobId === "string" ? detailsRec.async.jobId : undefined;
			const state = detailsRec.async.state;
			if (jobId && (state === "running" || state === "queued" || state === "starting")) {
				pendingAsyncByJobId.set(jobId, {
					callId,
					toolName: callMeta?.toolName ?? msg.toolName,
					generation: dispatchGeneration,
				});
				continue;
			}
		}

		// A `wait` snapshot settles previously acknowledged background calls with real job state.
		if (detailsRec && Array.isArray(detailsRec.jobs)) {
			for (const job of detailsRec.jobs) {
				if (!isRecord(job) || typeof job.id !== "string") continue;
				const pending = pendingAsyncByJobId.get(job.id);
				if (!pending || seenCallIds.has(pending.callId)) continue;
				const settled = settledAsyncOutcome(job);
				if (!settled.settled) continue;
				const baseMeta = callArgsById.get(pending.callId);
				const baseOutcome = evaluateToolSemanticOutcome(
					pending.toolName,
					undefined,
					!settled.semanticSuccess,
					baseMeta?.args,
				);
				upsert({
					toolCallId: pending.callId,
					entryId: entry.id,
					toolName: pending.toolName,
					effectiveToolName: baseOutcome.effectiveToolName,
					action: baseOutcome.action,
					target: baseOutcome.target,
					args: baseOutcome.effectiveArgs,
					details: job,
					isError: !settled.semanticSuccess,
					semanticSuccess: settled.semanticSuccess,
					isReadinessFailure: false,
					failureReason: settled.reason,
					timestamp: msg.timestamp,
					generation: pending.generation,
				});
				pendingAsyncByJobId.delete(job.id);
			}
		}

		if (detailsRec && Array.isArray(detailsRec.toolCommands) && detailsRec.toolCommands.length > 0) {
			const dispatches = detailsRec.toolCommands.filter((entry): entry is Record<string, unknown> =>
				isRecord(entry),
			);
			if (dispatches.length > 0) {
				const nonHelp = dispatches.filter(entry => entry.mode !== "help");
				const activeDispatches = nonHelp.length > 0 ? nonHelp : dispatches;
				for (let idx = 0; idx < activeDispatches.length; idx++) {
					const cmd = activeDispatches[idx]!;
					const cmdOutcome = evaluateToolSemanticOutcome(
						msg.toolName,
						{ toolCommands: [cmd] },
						Boolean(msg.isError || (typeof cmd.exitCode === "number" && cmd.exitCode !== 0)),
						isRecord(cmd.args) ? cmd.args : undefined,
						msg.useless,
					);
					if (cmdOutcome.ignored) continue;
					const cmdCallId = activeDispatches.length === 1 ? callId : `${callId}#cmd:${idx}`;
					upsert({
						toolCallId: cmdCallId,
						entryId: entry.id,
						toolName: msg.toolName,
						effectiveToolName: cmdOutcome.effectiveToolName,
						action: cmdOutcome.action,
						target: cmdOutcome.target,
						args: cmdOutcome.effectiveArgs,
						details: isRecord(cmd.inner) ? cmd.inner : msg.details,
						isError: Boolean(msg.isError || (typeof cmd.exitCode === "number" && cmd.exitCode !== 0)),
						semanticSuccess: cmdOutcome.semanticSuccess,
						isReadinessFailure: cmdOutcome.isReadinessFailure,
						failureReason: cmdOutcome.failureReason,
						timestamp: msg.timestamp,
						generation: dispatchGeneration,
					});
				}
				continue;
			}
		}

		const outcome = evaluateToolSemanticOutcome(
			msg.toolName,
			msg.details,
			Boolean(msg.isError),
			callMeta?.args,
			msg.useless,
		);
		if (outcome.ignored) continue;
		upsert({
			toolCallId: callId,
			entryId: entry.id,
			toolName: msg.toolName,
			effectiveToolName: outcome.effectiveToolName,
			action: outcome.action,
			target: outcome.target,
			args: outcome.effectiveArgs,
			details: msg.details,
			isError: Boolean(msg.isError),
			semanticSuccess: outcome.semanticSuccess,
			isReadinessFailure: outcome.isReadinessFailure,
			failureReason: outcome.failureReason,
			timestamp: msg.timestamp,
			generation: dispatchGeneration,
		});
	}
	return results;
}

function canonicalTargetValue(raw: string, cwd: string | undefined): string {
	const trimmed = raw.trim();
	if (/^skill:\/\//i.test(trimmed)) {
		return trimmed.replace(/\/SKILL\.md$/i, "").replace(/\/+$/, "");
	}
	if (!cwd || !trimmed || /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) return trimmed;
	if (trimmed.includes("/") || trimmed.includes("\\") || trimmed.startsWith(".")) {
		try {
			return resolveToCwd(normalizePathLikeInput(trimmed), cwd);
		} catch {
			return trimmed;
		}
	}
	return trimmed;
}

export function matchesToolTargetCriterion(
	criterion: { tool: string; action?: string; target?: string },
	observed: { effectiveToolName: string; toolName?: string; action?: string; target?: string },
	cwd?: string,
): boolean {
	const reqTool = normalizeAcceptanceToolName(criterion.tool);
	const obsEffective = normalizeAcceptanceToolName(observed.effectiveToolName);
	const obsRaw = observed.toolName ? normalizeAcceptanceToolName(observed.toolName) : "";
	const matchesTool =
		reqTool === obsEffective ||
		reqTool === obsRaw ||
		(reqTool.startsWith("_") && (reqTool.slice(1) === obsEffective || reqTool.slice(1) === obsRaw));
	if (!matchesTool) return false;
	if (criterion.action !== undefined && criterion.action.trim().length > 0) {
		const reqAction = criterion.action.trim();
		const obsAction = (observed.action ?? "").trim();
		if (reqAction !== obsAction) return false;
	}
	if (criterion.target !== undefined && criterion.target.trim().length > 0) {
		const reqTarget = criterion.target.trim();
		const obsTarget = (observed.target ?? "").trim();
		if (!obsTarget) return false;
		if (reqTarget !== obsTarget && canonicalTargetValue(reqTarget, cwd) !== canonicalTargetValue(obsTarget, cwd)) {
			return false;
		}
	}
	return true;
}

function outcomeMatchesExpected(
	expected: TodoExpectedOutcome | undefined,
	observed: { semanticSuccess: boolean; isError?: boolean },
): boolean {
	if (expected === "expected_error") {
		return !observed.semanticSuccess || Boolean(observed.isError);
	}
	return observed.semanticSuccess && !observed.isError;
}

export interface TodoCompletionValidation {
	ok: boolean;
	error?: string;
	evidence?: TodoEvidenceRecord[];
}

/**
 * Validate whether `task` is allowed to transition to `completed` given its
 * immutable `acceptance` criteria, recorded `unresolvedFailures`, and the
 * session's observed tool executions.
 */
export function validateTodoTaskCompletion(
	task: TodoItem,
	allPhases: readonly TodoPhase[],
	observedExecutions: readonly ObservedToolExecutionResult[],
	citedCallIds?: readonly string[],
	cwd?: string,
): TodoCompletionValidation {
	const minGeneration = task.generation ?? 0;

	// Fallback work cannot close the original task: neither its recorded evidence IDs nor
	// executions attributed to a fallback task count here (an unfinished fallback has no
	// evidence yet, so attribution is checked independently of evidence).
	const fallbackTasks = allPhases
		.flatMap(phase => phase.tasks)
		.filter(candidate => candidate.fallbackOf === task.content);
	const fallbackContents = new Set(fallbackTasks.map(candidate => candidate.content));
	const fallbackEvidenceCallIds = new Set<string>();
	for (const fb of fallbackTasks) {
		for (const ev of fb.evidence ?? []) {
			fallbackEvidenceCallIds.add(ev.toolCallId);
		}
	}
	const isFallbackAttributed = (obs: ObservedToolExecutionResult): boolean =>
		obs.activeTaskContent !== undefined &&
		obs.activeTaskContent !== task.content &&
		fallbackContents.has(obs.activeTaskContent);

	// Index observed executions strictly from journal/live tracker records (never self-asserted task.evidence).
	const byCallId = new Map<string, ObservedToolExecutionResult>();
	for (const obs of observedExecutions) {
		byCallId.set(obs.toolCallId, obs);
	}
	// Validate any explicitly cited call IDs first.
	const explicitRecords: ObservedToolExecutionResult[] = [];
	if (citedCallIds && citedCallIds.length > 0) {
		for (const rawId of citedCallIds) {
			const callId = rawId.trim();
			if (!callId) continue;
			if (fallbackEvidenceCallIds.has(callId)) {
				return {
					ok: false,
					error: `Cannot mark task "${task.content}" as done: call_id "${callId}" belongs to fallback task "${fallbackTasks.map(f => f.content).join(", ")}" and cannot close the original task.`,
				};
			}
			const direct = byCallId.get(callId);
			const matched = direct
				? [direct]
				: observedExecutions.filter(obs => obs.toolCallId.startsWith(`${callId}#cmd:`));
			if (matched.length === 0) {
				return {
					ok: false,
					error: `Cannot mark task "${task.content}" as done: cited call_id "${callId}" was not found in the session tool execution history.`,
				};
			}
			for (const obs of matched) {
				if (fallbackEvidenceCallIds.has(obs.toolCallId)) {
					return {
						ok: false,
						error: `Cannot mark task "${task.content}" as done: call_id "${callId}" belongs to fallback task "${fallbackTasks.map(f => f.content).join(", ")}" and cannot close the original task.`,
					};
				}
				if (isFallbackAttributed(obs)) {
					return {
						ok: false,
						error: `Cannot mark task "${task.content}" as done: cited call_id "${callId}" was executed under fallback task "${obs.activeTaskContent}" and cannot close the original task.`,
					};
				}
				if (obs.generation < minGeneration) {
					return {
						ok: false,
						error: `Cannot mark task "${task.content}" as done: cited call_id "${callId}" is from a prior todo plan generation (${obs.generation} < ${minGeneration}).`,
					};
				}
				explicitRecords.push(obs);
			}
		}
	}

	const currentGenExecutions = observedExecutions.filter(
		obs =>
			obs.generation >= minGeneration && !fallbackEvidenceCallIds.has(obs.toolCallId) && !isFallbackAttributed(obs),
	);

	const collectedEvidence: TodoEvidenceRecord[] = [];
	const addEvidence = (obs: ObservedToolExecutionResult) => {
		if (collectedEvidence.some(e => e.toolCallId === obs.toolCallId)) return;
		const rec: TodoEvidenceRecord = {
			toolCallId: obs.toolCallId,
			tool: obs.effectiveToolName,
			semanticSuccess: obs.semanticSuccess,
		};
		if (obs.entryId !== undefined) rec.entryId = obs.entryId;
		if (obs.action !== undefined) rec.action = obs.action;
		if (obs.target !== undefined) rec.target = obs.target;
		if (obs.isError) rec.isError = true;
		if (obs.timestamp !== undefined) rec.timestamp = obs.timestamp;
		rec.generation = obs.generation;
		collectedEvidence.push(rec);
	};

	// 1. Check explicit immutable acceptance criteria (`task.acceptance`).
	if (task.acceptance && task.acceptance.length > 0) {
		for (const criterion of task.acceptance) {
			const expected = criterion.expectedOutcome ?? "success";
			const matchingInGen = currentGenExecutions.filter(obs => matchesToolTargetCriterion(criterion, obs, cwd));

			// Also check task.unresolvedFailures for failures recorded directly on the task.
			const matchingTaskFailures = (task.unresolvedFailures ?? []).filter(
				f =>
					(f.generation ?? minGeneration) >= minGeneration &&
					matchesToolTargetCriterion(
						criterion,
						{
							effectiveToolName: f.tool,
							action: f.action,
							target: f.target,
						},
						cwd,
					),
			);

			const latestInGen = matchingInGen.at(-1);
			const criterionDesc = `${criterion.tool}${criterion.action ? ` (${criterion.action})` : ""}${criterion.target ? ` [${criterion.target}]` : ""}`;

			// If explicit call_id(s) were supplied, one of them must match this criterion.
			if (explicitRecords.length > 0) {
				const matchingExplicit = explicitRecords.find(obs => matchesToolTargetCriterion(criterion, obs, cwd));
				if (!matchingExplicit) {
					return {
						ok: false,
						error: `Cannot mark task "${task.content}" as done: cited call_id (${explicitRecords.map(r => r.toolCallId).join(", ")}) does not match required acceptance target "${criterionDesc}".`,
					};
				}
				if (!outcomeMatchesExpected(expected, matchingExplicit)) {
					return {
						ok: false,
						error: `Cannot mark task "${task.content}" as done: cited call_id "${matchingExplicit.toolCallId}" for "${criterionDesc}" did not satisfy expected outcome "${expected}" (${matchingExplicit.failureReason ?? "failed"}).`,
					};
				}
				// Ensure a newer call for the same target did not subsequently fail and invalidate readiness.
				if (
					latestInGen &&
					latestInGen.toolCallId !== matchingExplicit.toolCallId &&
					!outcomeMatchesExpected(expected, latestInGen)
				) {
					return {
						ok: false,
						error: `Cannot mark task "${task.content}" as done: later call "${latestInGen.toolCallId}" for "${criterionDesc}" failed (${latestInGen.failureReason ?? "unavailable"}), superseding earlier call "${matchingExplicit.toolCallId}".`,
					};
				}
				addEvidence(matchingExplicit);
				continue;
			}

			if (!latestInGen) {
				const failHint =
					matchingTaskFailures.length > 0
						? ` Observed ${matchingTaskFailures.length} failure(s): ${matchingTaskFailures.at(-1)?.reason}.`
						: " No execution of this tool/action was recorded in the current plan generation.";
				return {
					ok: false,
					error: `Cannot mark task "${task.content}" as done: acceptance requirement "${criterionDesc}" is not satisfied.${failHint} Use op: "block" with a reason if the tool is unavailable.`,
				};
			}

			if (!outcomeMatchesExpected(expected, latestInGen)) {
				return {
					ok: false,
					error: `Cannot mark task "${task.content}" as done: latest execution "${latestInGen.toolCallId}" for required "${criterionDesc}" failed (${latestInGen.failureReason ?? "unavailable"}). Use op: "block" with a reason or resolve the tool failure first.`,
				};
			}

			addEvidence(latestInGen);
		}
	}

	// 2. Check unresolved failures recorded on the task (covers plain-string tasks like session Q fixture).
	if (task.unresolvedFailures && task.unresolvedFailures.length > 0) {
		for (const failure of task.unresolvedFailures) {
			if ((failure.generation ?? minGeneration) < minGeneration) continue;
			const criterion = { tool: failure.tool, action: failure.action, target: failure.target };
			const matchingCalls = currentGenExecutions.filter(obs => matchesToolTargetCriterion(criterion, obs, cwd));
			const latestMatch = matchingCalls.at(-1);
			const resolvedByLatest =
				latestMatch !== undefined &&
				latestMatch.semanticSuccess &&
				!latestMatch.isError &&
				latestMatch.toolCallId !== failure.toolCallId;
			// For non-readiness operational errors (e.g. corrected path/command), allow an explicitly cited
			// verification call_id of the same tool that succeeded in the current generation.
			const citedResolution = !failure.isReadinessFailure
				? explicitRecords.find(
						obs =>
							obs.toolCallId !== failure.toolCallId &&
							obs.semanticSuccess &&
							!obs.isError &&
							matchesToolTargetCriterion({ tool: failure.tool, action: failure.action }, obs, cwd),
					)
				: undefined;
			if (!resolvedByLatest && !citedResolution) {
				const targetLabel = `${failure.tool}${failure.action ? ` (${failure.action})` : ""}${failure.target ? ` [${failure.target}]` : ""}`;
				return {
					ok: false,
					error: `Cannot mark task "${task.content}" as done: unresolved tool failure on "${targetLabel}" (call_id: ${failure.toolCallId}, reason: ${failure.reason}). Unrelated tool successes or fallbacks do not clear this failure; verify "${targetLabel}" succeeds or use op: "block" with reason.`,
				};
			}
			if (latestMatch && resolvedByLatest) addEvidence(latestMatch);
			else if (citedResolution) addEvidence(citedResolution);
		}
	}

	// 3. If explicit call_ids were passed on a plain task, verify they succeeded (unless covered by expected_error acceptance above).
	if (!task.acceptance?.length && explicitRecords.length > 0) {
		for (const obs of explicitRecords) {
			if (!obs.semanticSuccess || obs.isError) {
				return {
					ok: false,
					error: `Cannot mark task "${task.content}" as done: cited call_id "${obs.toolCallId}" (${obs.effectiveToolName}) failed (${obs.failureReason ?? "error"}).`,
				};
			}
			addEvidence(obs);
		}
	}

	return {
		ok: true,
		evidence: collectedEvidence.length > 0 ? collectedEvidence : task.evidence?.map(cloneEvidenceRecord),
	};
}

function normalizeAcceptanceInput(
	raw: typeof TodoAcceptanceTargetSchema.infer | Array<typeof TodoAcceptanceTargetSchema.infer> | undefined,
): TodoAcceptanceTarget[] | undefined {
	if (!raw) return undefined;
	const arr = Array.isArray(raw) ? raw : [raw];
	if (arr.length === 0) return undefined;
	return arr.map(item => {
		const target: TodoAcceptanceTarget = {
			kind: "tool_callable",
			tool: normalizeAcceptanceToolName(item.tool),
		};
		if (item.action !== undefined && item.action.trim().length > 0) target.action = item.action.trim();
		if (item.target !== undefined && item.target.trim().length > 0) target.target = item.target.trim();
		if (item.expectedOutcome !== undefined) target.expectedOutcome = item.expectedOutcome;
		return target;
	});
}

function acceptanceTargetsEqual(a: readonly TodoAcceptanceTarget[], b: readonly TodoAcceptanceTarget[]): boolean {
	if (a.length !== b.length) return false;
	return a.every((item, idx) => {
		const other = b[idx];
		if (!other) return false;
		return (
			item.kind === other.kind &&
			item.tool === other.tool &&
			(item.action ?? undefined) === (other.action ?? undefined) &&
			(item.target ?? undefined) === (other.target ?? undefined) &&
			(item.expectedOutcome ?? "success") === (other.expectedOutcome ?? "success")
		);
	});
}

function normalizeRawTaskEntry(
	raw: RawTaskEntry,
	defaultAcceptance: TodoAcceptanceTarget[] | undefined,
	defaultFallbackOf: string | undefined,
	generation: number,
): TodoItem {
	if (typeof raw === "string") {
		const item: TodoItem = { content: raw, status: "pending", generation };
		if (defaultAcceptance && defaultAcceptance.length > 0) {
			item.acceptance = defaultAcceptance.map(cloneAcceptanceTarget);
		}
		if (defaultFallbackOf) item.fallbackOf = defaultFallbackOf;
		return item;
	}
	const itemAcceptance = normalizeAcceptanceInput(raw.acceptance) ?? defaultAcceptance;
	const item: TodoItem = { content: raw.content, status: "pending", generation };
	if (itemAcceptance && itemAcceptance.length > 0) {
		item.acceptance = itemAcceptance.map(cloneAcceptanceTarget);
	}
	const fallbackOf = raw.fallback_of?.trim() || defaultFallbackOf;
	if (fallbackOf) item.fallbackOf = fallbackOf;
	return item;
}

/**
 * Reconcile incoming `nextPhases` against `previousPhases` so immutable
 * `acceptance`, `unresolvedFailures`, `fallbackOf`, and `generation` cannot be
 * silently stripped by external setters (`/todo`, RPC `set_todos`, Cursor sync,
 * markdown import), and any task flipped to `completed` without satisfying its
 * completion gate stays in its prior open/blocked state.
 */
export function reconcileAndValidateTodoPhases(
	previousPhases: readonly TodoPhase[],
	nextPhases: readonly TodoPhase[],
	observedExecutions: readonly ObservedToolExecutionResult[] = [],
	cwd?: string,
): { phases: TodoPhase[]; errors: string[] } {
	const errors: string[] = [];
	const prevByContent = new Map<string, TodoItem>();
	for (const phase of previousPhases) {
		for (const task of phase.tasks) {
			prevByContent.set(task.content, task);
		}
	}
	const incomingEvidenceByContent = new Map<string, string[]>();
	const cloned = cloneTodoPhases(nextPhases);
	for (const phase of cloned) {
		for (const task of phase.tasks) {
			const prev = prevByContent.get(task.content);
			if (task.evidence && task.evidence.length > 0 && prev?.status !== "completed") {
				incomingEvidenceByContent.set(
					task.content,
					task.evidence.map(e => e.toolCallId),
				);
			}
			// Never trust caller-forged `task.evidence` on incoming phases; only retain verified evidence from prior state.
			task.evidence =
				prev?.evidence && prev.evidence.length > 0 ? prev.evidence.map(cloneEvidenceRecord) : undefined;
			if (!prev) continue;
			// Preserve immutable acceptance criteria from prior task state.
			if (prev.acceptance && prev.acceptance.length > 0) {
				if (
					task.acceptance &&
					task.acceptance.length > 0 &&
					!acceptanceTargetsEqual(prev.acceptance, task.acceptance)
				) {
					errors.push(`Cannot modify immutable acceptance criteria on task "${task.content}"`);
				}
				task.acceptance = prev.acceptance.map(cloneAcceptanceTarget);
			}
			// Generation and fallback linkage are part of a task's identity: a setter cannot forge a
			// newer generation or unlink a fallback (which would let its evidence be reused).
			if (prev.generation !== undefined) {
				task.generation = prev.generation;
			}
			if (prev.fallbackOf !== undefined) {
				task.fallbackOf = prev.fallbackOf;
			} else {
				delete task.fallbackOf;
			}
			// Unresolved failures are authoritative from previous state: an incoming missing or
			// empty array (RPC set_todos, /todo import, Cursor mirror) cannot erase them. Only a
			// later successful execution of the same operation resolves one.
			if (prev.unresolvedFailures && prev.unresolvedFailures.length > 0) {
				task.unresolvedFailures = prev.unresolvedFailures.map(cloneFailureRecord);
			} else if (task.unresolvedFailures && task.unresolvedFailures.length === 0) {
				task.unresolvedFailures = undefined;
			}
			if (task.status === "blocked" && task.blocker === undefined && prev.blocker !== undefined) {
				task.blocker = prev.blocker;
			}
		}
	}

	// Validate any task transitioning to `completed` (or an already-completed task invalidated by new failures).
	for (const phase of cloned) {
		for (const task of phase.tasks) {
			if (task.status !== "completed") continue;
			const prev = prevByContent.get(task.content);
			const citedIds = incomingEvidenceByContent.get(task.content);
			// Fast path: plain task with no acceptance, no unresolved failures, and no caller-asserted evidence IDs.
			if (!task.acceptance?.length && !task.unresolvedFailures?.length && !citedIds?.length) continue;
			// Already-completed task from prior state stays valid unless new unresolvedFailures were recorded on it.
			if (prev?.status === "completed" && !task.unresolvedFailures?.length) continue;
			const validation = validateTodoTaskCompletion(task, cloned, observedExecutions, citedIds, cwd);
			if (!validation.ok) {
				errors.push(validation.error ?? `Task "${task.content}" cannot be marked completed`);
				task.status = prev && prev.status !== "completed" ? prev.status : "blocked";
				if (task.status === "blocked" && !task.blocker) {
					task.blocker =
						prev?.blocker ?? task.unresolvedFailures?.at(-1)?.reason ?? "acceptance criteria not yet satisfied";
				}
			} else if (validation.evidence && validation.evidence.length > 0) {
				task.evidence = validation.evidence;
				task.unresolvedFailures = undefined;
			}
		}
	}
	return { phases: cloned, errors };
}

/** Phase name for `init` given a flat `items` list with no explicit `phase`. */

/**
 * Whether a task entry is a JSON object/array rather than task text. The
 * argument repair layer stringifies non-string entries of a string array (a
 * phase object passed in `items`), so by the time they reach the tool they are
 * JSON text; storing that as a task label makes the task unaddressable.
 */
function isEncodedContainer(content: string): boolean {
	const trimmed = content.trim();
	if (!trimmed.startsWith("{") && !trimmed.startsWith("[")) return false;
	try {
		const parsed: unknown = JSON.parse(trimmed);
		return typeof parsed === "object" && parsed !== null;
	} catch {
		return false;
	}
}

/** Reject task entries that are not plain text; returns whether any were found. */
function rejectNonTextTasks(items: readonly RawTaskEntry[], errors: string[]): boolean {
	let rejected = false;
	for (const rawItem of items) {
		const content = typeof rawItem === "string" ? rawItem : rawItem.content;
		if (!isEncodedContainer(content)) continue;
		const preview = content.length > 80 ? `${content.slice(0, 80)}…` : content;
		errors.push(
			`Task entries must be plain strings, got ${preview}; group tasks into phases with list: [{phase, items: [...]}]`,
		);
		rejected = true;
	}
	return rejected;
}

const INIT_SHAPE_HINT =
	'init wants list: [{"phase": "Name", "items": ["task", ...]}] or flat items: ["task", ...] (JSON arrays, not strings)';

const TODO_FIELDS = new Set([
	"op",
	"list",
	"task",
	"phase",
	"items",
	"reason",
	"acceptance",
	"call_id",
	"call_ids",
	"fallback_of",
]);

/** Default phase name for flat `init` and `append` to an empty list. */
const DEFAULT_INIT_PHASE = "Tasks";

function initPhases(previousPhases: readonly TodoPhase[], entry: TodoOpEntryValue, errors: string[]): TodoPhase[] {
	// Models routinely flatten the single-phase init into `{op:"init", items:[...]}`
	// (optionally with a bare `phase`) instead of the canonical
	// `list: [{phase, items}]`. Accept that shape by synthesizing a one-phase list
	// so a common, recoverable mistake isn't a hard error. Models also fill unused
	// params with `[]`, so an empty `list` must not shadow non-empty `items`.
	const flat = entry.items && entry.items.length > 0 ? [{ phase: entry.phase, items: entry.items }] : undefined;
	const list = entry.list?.length ? entry.list : (flat ?? entry.list);
	if (!list) {
		errors.push(`Missing list for init operation; ${INIT_SHAPE_HINT}`);
		return [];
	}
	const nextGeneration = maxTodoGeneration(previousPhases) + 1;
	const defaultAcceptance = normalizeAcceptanceInput(entry.acceptance);
	const defaultFallbackOf = entry.fallback_of?.trim() || undefined;

	const prevByContent = new Map<string, TodoItem>();
	for (const phase of previousPhases) {
		for (const task of phase.tasks) {
			prevByContent.set(task.content, task);
		}
	}

	// Duplicate phase names / task contents would be permanently unaddressable
	// too (every targeting op resolves the first match), so reject them up front.
	const phases: TodoPhase[] = [];
	const seenPhases = new Set<string>();
	const seenTasks = new Set<string>();
	for (const listEntry of list) {
		if (rejectNonTextTasks(listEntry.items, errors)) continue;
		const name = listEntry.phase || DEFAULT_INIT_PHASE;
		if (seenPhases.has(name)) {
			errors.push(`Duplicate phase "${name}" in init list`);
		}
		seenPhases.add(name);
		const tasks: TodoItem[] = [];
		for (const rawItem of listEntry.items) {
			const content = typeof rawItem === "string" ? rawItem : rawItem.content;
			if (seenTasks.has(content)) {
				errors.push(`Duplicate task "${content}" in init list`);
			}
			seenTasks.add(content);
			tasks.push({ content, status: "pending" });
		}
		phases.push({ name, tasks });
	}

	// Prevent re-initializing around an existing unsatisfied immutable acceptance task.
	for (const prevTask of prevByContent.values()) {
		if (prevTask.status === "completed") continue;
		if (prevTask.acceptance && prevTask.acceptance.length > 0 && !seenTasks.has(prevTask.content)) {
			errors.push(
				`Cannot re-initialize todo list and drop task "${prevTask.content}" while its immutable acceptance criteria remain unsatisfied; keep "${prevTask.content}" in the list (or mark it blocked).`,
			);
		}
	}

	return list.map(listEntry => ({
		name: listEntry.phase || DEFAULT_INIT_PHASE,
		tasks: listEntry.items.map<TodoItem>(rawItem => {
			const task = normalizeRawTaskEntry(
				rawItem,
				listEntry.items.length === 1 ? defaultAcceptance : undefined,
				defaultFallbackOf,
				nextGeneration,
			);
			const prev = prevByContent.get(task.content);
			if (prev) {
				if (prev.acceptance && prev.acceptance.length > 0) {
					if (
						task.acceptance &&
						task.acceptance.length > 0 &&
						!acceptanceTargetsEqual(prev.acceptance, task.acceptance)
					) {
						errors.push(`Cannot overwrite immutable acceptance criteria on task "${task.content}"`);
					}
					task.acceptance = prev.acceptance.map(cloneAcceptanceTarget);
				}
				if (prev.unresolvedFailures && prev.unresolvedFailures.length > 0) {
					task.unresolvedFailures = prev.unresolvedFailures.map(f => ({
						...cloneFailureRecord(f),
						generation: nextGeneration,
					}));
				}
				// Fallback linkage survives a replan: relinking an existing task would let a
				// fallback's evidence close the original.
				if (prev.fallbackOf !== undefined) {
					task.fallbackOf = prev.fallbackOf;
				} else {
					delete task.fallbackOf;
				}
				if (prev.status === "blocked") {
					task.status = "blocked";
					task.blocker = prev.blocker;
				}
			}
			return task;
		}),
	}));
}

function appendItems(phases: TodoPhase[], entry: TodoOpEntryValue, errors: string[]): TodoPhase[] {
	if (entry.phase === "") {
		errors.push("Missing phase name for append operation");
		return phases;
	}
	if (!entry.items || entry.items.length === 0) {
		errors.push("Missing items for append operation");
		return phases;
	}
	if (rejectNonTextTasks(entry.items, errors)) return phases;

	// Validate the whole batch before mutating so a failing op reports every
	// duplicate and leaves nothing half-applied.
	const seen = new Set<string>();
	let hasDuplicate = false;
	for (const rawItem of entry.items) {
		const content = typeof rawItem === "string" ? rawItem : rawItem.content;
		if (seen.has(content) || findTaskByContent(phases, content)) {
			errors.push(`Task "${content}" already exists`);
			hasDuplicate = true;
		}
		seen.add(content);
	}
	if (hasDuplicate) return phases;

	const fallbackOf = entry.fallback_of?.trim() || undefined;
	if (fallbackOf) {
		const originalHit = findTaskByContent(phases, fallbackOf);
		if (!originalHit) {
			errors.push(`Fallback target task "${fallbackOf}" not found`);
			return phases;
		}
		// Ensure original task remains blocked/open when a fallback is introduced.
		if (originalHit.task.status !== "blocked" && originalHit.task.status !== "completed") {
			const firstFallbackContent =
				typeof entry.items[0] === "string" ? entry.items[0] : (entry.items[0]?.content ?? "fallback task");
			originalHit.task.status = "blocked";
			originalHit.task.blocker =
				originalHit.task.blocker ??
				originalHit.task.unresolvedFailures?.at(-1)?.reason ??
				`blocked; fallback task: ${firstFallbackContent}`;
		}
	}

	const active = entry.phase === undefined ? nextActionableTask(phases) : undefined;
	const name =
		entry.phase ??
		(active ? phases.find(phase => phase.tasks.includes(active))?.name : phases.at(-1)?.name) ??
		DEFAULT_INIT_PHASE;
	let phase = findPhaseByName(phases, name);
	if (!phase) {
		phase = { name, tasks: [] };
		phases.push(phase);
	}

	const currentGen = maxTodoGeneration(phases);
	const defaultAcceptance = normalizeAcceptanceInput(entry.acceptance);
	for (const rawItem of entry.items) {
		const task = normalizeRawTaskEntry(
			rawItem,
			entry.items.length === 1 ? defaultAcceptance : undefined,
			fallbackOf,
			currentGen,
		);
		if (task.fallbackOf && !fallbackOf) {
			const orig = findTaskByContent(phases, task.fallbackOf);
			if (!orig) {
				errors.push(`Fallback target task "${task.fallbackOf}" not found`);
				return phases;
			}
			if (orig.task.status !== "blocked" && orig.task.status !== "completed") {
				orig.task.status = "blocked";
				orig.task.blocker =
					orig.task.blocker ??
					orig.task.unresolvedFailures?.at(-1)?.reason ??
					`blocked; fallback task: ${task.content}`;
			}
		}
		phase.tasks.push(task);
	}
	return phases;
}

function removeTasks(phases: TodoPhase[], entry: TodoOpEntryValue, errors: string[]): TodoPhase[] {
	const targets = new Set(getTaskTargets(phases, entry, errors));
	if (targets.size === 0) return phases;
	for (const task of targets) {
		if (task.acceptance && task.acceptance.length > 0 && task.status !== "completed") {
			errors.push(
				`Cannot remove task "${task.content}" while its immutable acceptance criteria remain unsatisfied; mark it blocked with a reason instead.`,
			);
			return phases;
		}
	}
	for (const phase of phases) {
		phase.tasks = phase.tasks.filter(candidate => !targets.has(candidate));
	}
	return phases;
}

function applyEntry(
	phases: TodoPhase[],
	entry: TodoOpEntryValue,
	errors: string[],
	observedExecutions: readonly ObservedToolExecutionResult[] = [],
	cwd?: string,
): TodoPhase[] {
	switch (entry.op) {
		case "init":
			return initPhases(phases, entry, errors);
		case "start": {
			const contents = todoTaskTargets(phases, entry.task);
			if (contents.length > 1) {
				errors.push("start takes a single task: only one task can be in progress");
				return phases;
			}
			const hit = resolveTaskOrError(phases, contents[0], errors);
			if (!hit) return phases;
			for (const phase of phases) {
				for (const candidate of phase.tasks) {
					if (candidate.status === "in_progress" && candidate !== hit.task) {
						candidate.status = "pending";
					}
				}
			}
			hit.task.status = "in_progress";
			return phases;
		}
		case "done": {
			const citedCallIds: string[] = [];
			if (typeof entry.call_id === "string" && entry.call_id.trim()) {
				citedCallIds.push(entry.call_id.trim());
			}
			if (Array.isArray(entry.call_ids)) {
				for (const id of entry.call_ids) {
					if (typeof id === "string" && id.trim()) citedCallIds.push(id.trim());
				}
			}
			for (const task of getTaskTargets(phases, entry, errors)) {
				const validation = validateTodoTaskCompletion(
					task,
					phases,
					observedExecutions,
					citedCallIds.length > 0 ? citedCallIds : undefined,
					cwd,
				);
				if (!validation.ok) {
					errors.push(validation.error ?? `Task "${task.content}" cannot be marked done`);
					continue;
				}
				task.status = "completed";
				task.blocker = undefined;
				task.unresolvedFailures = undefined;
				if (validation.evidence && validation.evidence.length > 0) {
					task.evidence = validation.evidence;
				}
			}
			return phases;
		}
		case "drop": {
			for (const task of getTaskTargets(phases, entry, errors)) {
				if (task.acceptance && task.acceptance.length > 0 && task.status !== "completed") {
					errors.push(
						`Cannot drop task "${task.content}" while its immutable acceptance criteria remain unsatisfied; use op: "block" with a reason if blocked.`,
					);
					continue;
				}
				task.status = "abandoned";
			}
			return phases;
		}
		case "block": {
			if (!entry.task && !entry.phase) {
				errors.push("block requires a task or phase target");
				return phases;
			}
			const reason = entry.reason?.replace(/\s+/g, " ").trim() || undefined;
			for (const task of getTaskTargets(phases, entry, errors)) {
				if (task.status !== "pending" && task.status !== "in_progress" && task.status !== "blocked") continue;
				task.status = "blocked";
				task.blocker = reason;
			}
			return phases;
		}
		case "unblock": {
			if (!entry.task && !entry.phase) {
				errors.push("unblock requires a task or phase target");
				return phases;
			}
			for (const task of getTaskTargets(phases, entry, errors)) {
				if (task.status === "blocked") {
					task.status = "pending";
					task.blocker = undefined;
				}
			}
			return phases;
		}
		case "rm":
			return removeTasks(phases, entry, errors);
		case "append":
			return appendItems(phases, entry, errors);
		case "view":
			return phases;
	}
}

/**
 * Infer a missing `op` from the raw argument shape. Only unambiguous shapes
 * are inferred:
 * - `list` → `init` (list is init-only)
 * - `items` + `phase` → `append` (lazily creates the phase, so the result
 *   matches a single-phase init when nothing exists yet)
 * - bare `items` with no existing todos → `init` (nothing to overwrite)
 * Targeting args alone (`task`/`phase`) map to several ops and stay an error.
 */
function inferTodoOp(args: Record<string, unknown>, hasExistingPhases: boolean): TodoOperation | undefined {
	if (Array.isArray(args.list) && args.list.length > 0) return "init";
	if (Array.isArray(args.items) && args.items.length > 0) {
		if (typeof args.phase === "string" && args.phase) return "append";
		if (!hasExistingPhases) return "init";
	}
	return undefined;
}

/**
 * Validate execute-time arguments, repairing an omitted `op`. The tool sets
 * `lenientArgValidation`, so the agent loop hands `execute()` the raw
 * arguments when schema validation fails; the only failure repaired here is
 * a missing `op` alongside an unambiguous payload (models routinely send
 * `{list:[...]}` with no op). Anything else returns the schema error text
 * for a normal model retry.
 */
function resolveTodoParams(raw: unknown, hasExistingPhases: boolean): TodoOpEntryValue | string {
	// Undeclared keys are otherwise dropped silently, so `{op:"init", tasks:[...]}`
	// would fail as "missing list" without telling the model which key was wrong.
	if (isRecord(raw) && (raw.op === "init" || raw.op === "append")) {
		const unknown = Object.keys(raw).filter(key => !TODO_FIELDS.has(key));
		if (unknown.length > 0) {
			const names = unknown.map(key => `"${key}"`).join(", ");
			return `Invalid todo arguments: unknown field ${names}; ${raw.op === "init" ? INIT_SHAPE_HINT : 'append wants items: ["task", ...] and optional phase'}`;
		}
	}
	const direct = todoSchema(raw);
	if (!(direct instanceof type.errors)) return direct;
	if (isRecord(raw) && raw.op === undefined) {
		const inferred = inferTodoOp(raw, hasExistingPhases);
		if (inferred) {
			const repaired = todoSchema({ ...raw, op: inferred });
			if (!(repaired instanceof type.errors)) return repaired;
		}
	}
	return `Invalid todo arguments: ${direct.summary}`;
}

function applyParams(
	phases: TodoPhase[],
	params: TodoOpEntryValue,
	observedExecutions: readonly ObservedToolExecutionResult[] = [],
	cwd?: string,
): { phases: TodoPhase[]; errors: string[] } {
	const errors: string[] = [];
	const next = applyEntry(phases, params, errors, observedExecutions, cwd);
	normalizeInProgressTask(next);
	return { phases: next, errors };
}

/** Apply an array of `todo`-style ops to existing phases. Used by /todo slash command. */
export function applyOpsToPhases(
	currentPhases: TodoPhase[],
	ops: TodoOpEntryValue[],
	observedExecutions: readonly ObservedToolExecutionResult[] = [],
	cwd?: string,
): { phases: TodoPhase[]; errors: string[] } {
	const errors: string[] = [];
	let next = clonePhases(currentPhases);
	for (const op of ops) {
		next = applyEntry(next, op, errors, observedExecutions, cwd);
	}
	normalizeInProgressTask(next);
	return { phases: next, errors };
}

// =============================================================================
// Markdown round-trip
// =============================================================================

const STATUS_TO_MARKER: Record<TodoStatus, string> = {
	pending: " ",
	in_progress: "/",
	completed: "x",
	abandoned: "-",
	blocked: "!",
};

const TODO_CONTINUATION_INDENT = "  ";

export function resolveTodoMarkdownPath(input: string, cwd: string): string {
	const raw = normalizePathLikeInput(input) || "TODO.md";
	return resolveToCwd(raw, cwd);
}

interface SerializedTodoMeta {
	acceptance?: TodoAcceptanceTarget[];
	evidence?: TodoEvidenceRecord[];
	unresolvedFailures?: TodoFailureRecord[];
	fallbackOf?: string;
	generation?: number;
}

function serializeTaskMetaComment(task: TodoItem): string {
	const meta: SerializedTodoMeta = {};
	let hasMeta = false;
	if (task.acceptance && task.acceptance.length > 0) {
		meta.acceptance = task.acceptance;
		hasMeta = true;
	}
	if (task.evidence && task.evidence.length > 0) {
		meta.evidence = task.evidence;
		hasMeta = true;
	}
	if (task.unresolvedFailures && task.unresolvedFailures.length > 0) {
		meta.unresolvedFailures = task.unresolvedFailures;
		hasMeta = true;
	}
	if (task.fallbackOf !== undefined) {
		meta.fallbackOf = task.fallbackOf;
		hasMeta = true;
	}
	if (task.generation !== undefined && task.generation > 0) {
		meta.generation = task.generation;
		hasMeta = true;
	}
	if (!hasMeta) return "";
	return ` <!-- todo-meta: ${JSON.stringify(meta).replace(/-->/g, "--\\u003e")} -->`;
}

/** Render todo phases as a Markdown checklist suitable for editing/copying. */
export function phasesToMarkdown(phases: TodoPhase[]): string {
	if (phases.length === 0) return "# Todos\n";
	const out: string[] = [];
	for (let i = 0; i < phases.length; i++) {
		if (i > 0) out.push("");
		out.push(`# ${phases[i].name}`);
		for (const task of phases[i].tasks) {
			// A blocked task's reason rides in a trailing HTML comment: invisible in
			// rendered markdown, unambiguous to parse back (task content can't
			// contain the comment delimiters), so the note survives `/todo edit` and
			// export/import round-trips.
			const blockerNote = task.status === "blocked" && task.blocker ? ` <!-- blocker: ${task.blocker} -->` : "";
			const metaComment = serializeTaskMetaComment(task);
			const [firstLine, ...continuations] = task.content.split("\n");
			out.push(`- [${STATUS_TO_MARKER[task.status]}] ${firstLine}${blockerNote}${metaComment}`);
			for (const line of continuations) {
				// Escape heading/list prefixes and mark blank lines that belong to the task.
				const escaped = line.replace(/^(\s*)(?=[#*+\\-]|$)/, "$1\\");
				out.push(`${TODO_CONTINUATION_INDENT}${escaped}`);
			}
		}
	}
	return `${out.join("\n")}\n`;
}

const MARKER_TO_STATUS: Record<string, TodoStatus> = {
	" ": "pending",
	"": "pending",
	x: "completed",
	X: "completed",
	"/": "in_progress",
	">": "in_progress",
	"-": "abandoned",
	"~": "abandoned",
	"!": "blocked",
};

const TODO_HEADING_PATTERN = /^#{1,6}\s+(.+?)\s*$/;
// Some editors and Markdown serializers escape the checkbox brackets.
const TODO_CHECKBOX_PATTERN = /^[-*+]\s*\\?\[(.?)\\?\](?:\s(.*))?$/s;

/** Parse a Markdown checklist back into todo phases. */
export function markdownToPhases(md: string): { phases: TodoPhase[]; errors: string[] } {
	const errors: string[] = [];
	const phases: TodoPhase[] = [];
	let currentPhase: TodoPhase | undefined;

	const lines = md.split(/\r?\n/);
	for (let lineNum = 0; lineNum < lines.length; lineNum++) {
		const raw = lines[lineNum];

		const trimmed = raw.trim();
		if (!trimmed) continue;

		const headingMatch = TODO_HEADING_PATTERN.exec(trimmed);
		if (headingMatch) {
			currentPhase = { name: headingMatch[1].trim(), tasks: [] };
			phases.push(currentPhase);
			continue;
		}

		// Tolerate backslash-escaped brackets (`- \[x\]`): some editors and
		// markdown serializers escape `[` (and `]`) when round-tripping, yet the
		// line still renders as a normal `[x]` checkbox. Accept either form.
		const taskMatch = TODO_CHECKBOX_PATTERN.exec(raw.trimStart());
		const taskLine = lineNum + 1;
		if (!taskMatch) {
			errors.push(`Line ${taskLine}: unrecognized syntax "${trimmed}"`);
			continue;
		}

		const contentLines = [taskMatch[2] ?? ""];
		while (lines[lineNum + 1]?.startsWith(TODO_CONTINUATION_INDENT)) {
			const line = lines[lineNum + 1].slice(TODO_CONTINUATION_INDENT.length);
			// Preserve blank separators and indented headings and checkboxes.
			const trimmedLine = line.trim();
			if (!trimmedLine || TODO_HEADING_PATTERN.test(trimmedLine) || TODO_CHECKBOX_PATTERN.test(trimmedLine)) break;
			contentLines.push(line.replace(/^(\s*)\\(?=[#*+\\-]|$)/, "$1"));
			lineNum++;
		}
		let rawContent = contentLines.length === 1 ? contentLines[0].trim() : contentLines.join("\n");
		if (!rawContent) {
			errors.push(`Line ${taskLine}: unrecognized syntax "${trimmed}"`);
			continue;
		}
		if (!currentPhase) {
			currentPhase = { name: "Todos", tasks: [] };
			phases.push(currentPhase);
		}
		const marker = taskMatch[1];
		const status = MARKER_TO_STATUS[marker];
		if (!status) {
			errors.push(`Line ${taskLine}: unknown status marker "[${marker}]" (use [ ], [x], [/], [-], [!])`);
			continue;
		}
		let parsedMeta: SerializedTodoMeta | undefined;
		const metaMatch = /^(.*?)\s*<!--\s*todo-meta:\s*(.*?)\s*-->$/.exec(rawContent);
		if (metaMatch) {
			rawContent = metaMatch[1].trim();
			try {
				const rawJson = metaMatch[2].replace(/--\\u003e/g, "-->");
				const parsed = JSON.parse(rawJson);
				if (isRecord(parsed)) parsedMeta = parsed as SerializedTodoMeta;
			} catch {
				// Ignore malformed meta comment.
			}
		}
		const blockerMatch = /^(.*?)\s*<!--\s*blocker:\s*(.*?)\s*-->$/.exec(rawContent);
		const item: TodoItem =
			status === "blocked" && blockerMatch
				? { content: blockerMatch[1].trim(), status, blocker: blockerMatch[2].trim() }
				: { content: rawContent, status };
		if (parsedMeta) {
			if (Array.isArray(parsedMeta.acceptance) && parsedMeta.acceptance.length > 0) {
				item.acceptance = parsedMeta.acceptance.map(cloneAcceptanceTarget);
			}
			if (Array.isArray(parsedMeta.evidence) && parsedMeta.evidence.length > 0) {
				item.evidence = parsedMeta.evidence.map(cloneEvidenceRecord);
			}
			if (Array.isArray(parsedMeta.unresolvedFailures) && parsedMeta.unresolvedFailures.length > 0) {
				item.unresolvedFailures = parsedMeta.unresolvedFailures.map(cloneFailureRecord);
			}
			if (typeof parsedMeta.fallbackOf === "string" && parsedMeta.fallbackOf) {
				item.fallbackOf = parsedMeta.fallbackOf;
			}
			if (typeof parsedMeta.generation === "number") {
				item.generation = parsedMeta.generation;
			}
		}
		currentPhase.tasks.push(item);
	}

	normalizeInProgressTask(phases);
	return { phases, errors };
}

function formatSummary(phases: TodoPhase[], errors: string[], readOnly = false): string {
	const tasks = phases.flatMap(phase => phase.tasks);
	if (tasks.length === 0) {
		if (errors.length > 0) return `Errors: ${errors.join("; ")}`;
		return readOnly ? "Todo list is empty." : "Todo list cleared.";
	}

	const remainingByPhase = phases
		.map(phase => ({
			name: phase.name,
			tasks: phase.tasks.filter(task => task.status === "pending" || task.status === "in_progress"),
		}))
		.filter(phase => phase.tasks.length > 0);
	const remainingTasks = remainingByPhase.flatMap(phase => phase.tasks.map(task => ({ ...task, phase: phase.name })));
	const blockedTasks = phases.flatMap(phase =>
		phase.tasks.filter(task => task.status === "blocked").map(task => ({ ...task, phase: phase.name })),
	);

	let currentIdx = phases.findIndex(phase =>
		phase.tasks.some(task => task.status === "pending" || task.status === "in_progress"),
	);
	if (currentIdx === -1) {
		currentIdx = phases.findIndex(phase => phase.tasks.some(task => task.status === "blocked"));
	}
	if (currentIdx === -1) currentIdx = phases.length - 1;
	const current = phases[currentIdx];
	const done = current.tasks.filter(task => task.status === "completed").length;

	const lines: string[] = [];
	if (errors.length > 0) lines.push(`Errors: ${errors.join("; ")}`);
	if (remainingTasks.length === 0) {
		if (blockedTasks.length > 0) {
			lines.push(`Remaining items: none (${blockedTasks.length} blocked).`);
		} else {
			lines.push("Remaining items: none.");
		}
	} else {
		lines.push(`Remaining items (${remainingTasks.length}):`);
		for (const task of remainingTasks) {
			lines.push(`  - ${task.content} [${task.status}] (${task.phase})`);
		}
	}
	// Count only completed tasks as `done`; dropped (abandoned) and blocked tasks are reported separately.
	const completedAll = tasks.filter(task => task.status === "completed").length;
	const blockedAll = blockedTasks.length;
	const droppedAll = tasks.filter(task => task.status === "abandoned").length;
	const workedAhead = phases.some(
		(phase, idx) =>
			idx > currentIdx && phase.tasks.some(task => task.status === "completed" || task.status === "abandoned"),
	);
	lines.push(
		`Overall: ${completedAll}/${tasks.length} done, ${remainingTasks.length} open${blockedAll > 0 ? `, ${blockedAll} blocked` : ""}${droppedAll > 0 ? `, ${droppedAll} dropped` : ""}.`,
	);
	lines.push(
		`Active phase ${currentIdx + 1}/${phases.length} "${current.name}" (${done}/${current.tasks.length})${
			workedAhead
				? " — the in-progress pointer auto-advances to the earliest open task on each completion, so it can sit behind out-of-order work (nothing was un-completed)."
				: "."
		}`,
	);
	for (const phase of phases) {
		lines.push(`  ${phase.name}:`);
		for (const task of phase.tasks) {
			const checkbox = task.status === "completed" ? "[X]" : "[ ]";
			const statusTag =
				task.status === "in_progress"
					? " (in progress)"
					: task.status === "abandoned"
						? " (dropped)"
						: task.status === "blocked"
							? task.blocker
								? ` (blocked: ${task.blocker})`
								: " (blocked)"
							: "";
			const evidenceTag =
				task.status === "completed" && task.evidence && task.evidence.length > 0
					? ` [evidence: ${task.evidence.map(e => e.toolCallId).join(", ")}]`
					: "";
			const fallbackTag = task.fallbackOf ? ` (fallback for: ${task.fallbackOf})` : "";
			lines.push(`    - ${checkbox} ${task.content}${statusTag}${fallbackTag}${evidenceTag}`);
		}
	}
	return lines.join("\n");
}

// =============================================================================
// Tool Class
// =============================================================================

export class TodoTool implements AgentTool<typeof todoSchema, TodoToolDetails> {
	readonly name = "todo";
	readonly approval = "read" as const;
	readonly label = "Todo";
	readonly summary = "Write a structured todo list to track progress within a session";
	readonly description: string;
	readonly parameters = todoSchema;
	readonly concurrency = "exclusive";
	readonly strict = true;
	// Raw args reach execute() on schema failure; resolveTodoParams re-validates
	// and repairs the one recoverable shape (missing `op`, unambiguous payload).
	readonly lenientArgValidation = true;

	readonly loadMode = "discoverable";
	constructor(private readonly session: ToolSession) {
		this.description = prompt.render(todoDescription);
	}

	async execute(
		_toolCallId: string,
		params: TodoParams,
		signal?: AbortSignal,
		_onUpdate?: AgentToolUpdateCallback<TodoToolDetails>,
		_context?: AgentToolContext,
	): Promise<AgentToolResult<TodoToolDetails>> {
		const previousPhases = clonePhases(this.session.getTodoPhases?.() ?? []);
		const storage = this.session.getSessionFile() ? "session" : "memory";
		const resolved = resolveTodoParams(params, previousPhases.length > 0);
		if (typeof resolved === "string") {
			return {
				content: [{ type: "text", text: resolved }],
				details: { phases: previousPhases, storage },
				isError: true,
			};
		}
		const entry = resolved;
		const op = entry.op;
		// Pure-view calls are reads: no normalization, no state write.
		const readOnly = op === "view";
		const branchEntries = this.session.sessionManager?.getBranch?.() ?? [];
		const observedExecutions = readOnly ? [] : extractBranchToolExecutions(branchEntries);
		const { phases: updated, errors } = readOnly
			? { phases: previousPhases, errors: [] as string[] }
			: applyParams(clonePhases(previousPhases), entry, observedExecutions, this.session.cwd);
		let current = previousPhases;
		let uncommitted: TodoToolDetails["uncommitted"];
		if (op !== "view" && errors.length === 0) {
			const commit = () => this.session.setTodoPhases?.(updated);
			const asked = this.session.applyTodoChange?.({ op, previous: previousPhases, next: updated }, commit, signal);
			if (!asked) commit();
			else {
				// A decider that commits does so before returning, so awaiting a plain result adds no delay to the commit.
				const outcome = await asked;
				if (outcome.kind !== "committed") {
					errors.push(outcome.message);
					uncommitted = outcome.kind;
					current = clonePhases(this.session.getTodoPhases?.() ?? []);
				}
			}
		}
		// A batch with any error is discarded wholesale: persisting a
		// half-applied batch makes the natural retry hit "already exists" for
		// the ops that did land. State and rendered summary stay as they are.
		const failed = errors.length > 0;
		const effective = failed ? current : updated;
		const completedTasks = readOnly || failed ? [] : getCompletionTransitions(previousPhases, updated);
		const details: TodoToolDetails = { op, phases: effective, storage };
		if (uncommitted) details.uncommitted = uncommitted;
		if (completedTasks.length > 0) details.completedTasks = completedTasks;

		return {
			content: [{ type: "text", text: formatSummary(effective, errors, readOnly) }],
			details,
			isError: errors.length > 0 ? true : undefined,
		};
	}
}
