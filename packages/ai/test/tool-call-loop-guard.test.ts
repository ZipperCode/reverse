import { describe, expect, test } from "bun:test";
import type { AssistantMessage, ToolCall, ToolResultMessage } from "@reverse/ai";
import { ToolCallLoopGuard } from "@reverse/ai/utils/tool-call-loop-guard";
import { INTENT_FIELD } from "@reverse/wire";
import { assistantMessage, toolResultMessage } from "./helpers/uai2";

interface CallSpec {
	name: string;
	args?: Record<string, unknown>;
	/** Result text; omitted → no tool result recorded. */
	result?: string;
	isError?: boolean;
	useless?: boolean;
}

let nextId = 0;

/** One assistant turn issuing `calls` (optionally after `text`), with their results. */
function turn(calls: CallSpec[], text?: string) {
	const toolCalls: ToolCall[] = calls.map(({ name, args = {} }) => ({
		type: "toolCall",
		id: `tc_${nextId++}`,
		name,
		arguments: args,
	}));
	const message = assistantMessage([...(text ? [{ type: "text" as const, text }] : []), ...toolCalls], {
		api: "openai-responses",
		provider: "openai",
		model: "test-model",
	});
	const toolResults = calls.flatMap(({ name, result, isError = false, useless }, index) =>
		result === undefined
			? []
			: [
					toolResultMessage(toolCalls[index]!.id, result, {
						toolName: name,
						isError,
						...(useless === undefined ? {} : { useless }),
					}),
				],
	);
	return { message, toolResults };
}

const bash = (command: string, result?: string): CallSpec => ({ name: "bash", args: { command }, result });
const guardOf = (threshold: number, exemptTools: string[] = []) => new ToolCallLoopGuard({ threshold, exemptTools });

describe("ToolCallLoopGuard", () => {
	test("detects the fifth consecutive identical tool call", () => {
		const guard = guardOf(5, ["job", "irc"]);
		const call = { name: "bash", args: { command: "pytest -q", timeout: 120 }, result: "1263 passed, 4 skipped" };
		const detections = Array.from({ length: 5 }, () => guard.recordTurn(turn([call])));
		expect(detections.slice(0, 4)).toEqual([null, null, null, null]);
		expect(detections[4]).toEqual({
			kind: "repeated_tool_call",
			toolName: "bash",
			count: 5,
			resultSummary: "1263 passed, 4 skipped",
			argumentsSummary: '{"command":"pytest -q","timeout":120}',
		});
	});

	test("detects incrementing echo suffixes when assistant text repeats", () => {
		const guard = guardOf(5);
		const detections = Array.from({ length: 5 }, (_, i) =>
			guard.recordTurn(turn([bash(`echo merge-live-${i}`)], "Merging the next live revision.")),
		);
		expect(detections.slice(0, 4)).toEqual([null, null, null, null]);
		expect(detections[4]).toMatchObject({ toolName: "bash", count: 5 });
	});

	test.each([
		[
			"reads of distinct file paths",
			(i: number) => turn([{ name: "read", args: { path: `src/file-${i}.ts` } }], "Reading."),
		],
		[
			"grep pagination through skip",
			(i: number) => turn([{ name: "grep", args: { pattern: "todo", path: "src", skip: i * 100 } }], "Next page."),
		],
		[
			"a shell sweep over distinct test files",
			(i: number) => turn([bash(`bun test test/case-${i}.test.ts`)], "Next file."),
		],
		[
			"value drift when assistant text changes",
			(i: number) => turn([bash(`echo merge-live-${i}`)], `Iteration ${i}.`),
		],
	])("does not flag %s", (_, makeTurn) => {
		const guard = guardOf(5);
		for (let i = 0; i < 8; i++) expect(guard.recordTurn(makeTurn(i))).toBeNull();
	});

	test("resets value-drift counts after a turn without tool calls", () => {
		const guard = guardOf(3);
		const text = "Continue checking the merge status.";
		const drift = (i: number) => turn([bash(`echo merge-live-${i}`)], text);
		expect([drift(1), turn([], text), drift(2), drift(3)].map(t => guard.recordTurn(t))).toEqual([
			null,
			null,
			null,
			null,
		]);
		expect(guard.recordTurn(drift(4))).toMatchObject({ toolName: "bash", count: 3 });
	});

	test("canonicalizes argument key order and ignores harness intent fields", () => {
		const guard = guardOf(2);
		expect(guard.recordTurn(turn([{ name: "read", args: { path: "a.ts", [INTENT_FIELD]: "first" } }]))).toBeNull();
		expect(
			guard.recordTurn(turn([{ name: "read", args: { [INTENT_FIELD]: "second", path: "a.ts" } }])),
		).toMatchObject({
			toolName: "read",
			count: 2,
		});
	});

	test("resets the consecutive count on a different call", () => {
		const guard = guardOf(3);
		const turns = [
			turn([bash("pytest -q")]),
			turn([{ name: "read", args: { path: "src/index.ts" } }]),
			turn([bash("pytest -q")]),
		];
		expect(turns.map(t => guard.recordTurn(t))).toEqual([null, null, null]);
	});

	test("re-detects continued identical calls past the threshold (issue #12564)", () => {
		const guard = guardOf(2);
		const counts = Array.from({ length: 4 }, () => guard.recordTurn(turn([{ name: "todo" }]))?.count ?? null);
		expect(counts).toEqual([null, 2, 3, 4]);
	});

	test("ignores exempt polling tools", () => {
		const guard = guardOf(2, ["job"]);
		const poll = () => turn([{ name: "job", args: { poll: ["abc"] }, result: "running" }]);
		expect([poll(), poll()].map(t => guard.recordTurn(t))).toEqual([null, null]);
	});
});

describe("ToolCallLoopGuard multi-call turns", () => {
	const batchA = () => [bash("echo a"), { name: "read", args: { path: "a.ts" } }];

	test("counts consecutive identical multi-call batches toward the threshold", () => {
		const guard = guardOf(3);
		expect([batchA(), batchA()].map(calls => guard.recordTurn(turn(calls)))).toEqual([null, null]);
		expect(guard.recordTurn(turn(batchA()))).toMatchObject({ toolName: "bash", count: 3 });
	});

	test("resets on a turn with no tool calls", () => {
		const guard = guardOf(2);
		expect([turn(batchA()), turn([]), turn(batchA())].map(t => guard.recordTurn(t))).toEqual([null, null, null]);
	});

	// An exempt poll between identical turns hides the loop only when it was idle: its tool
	// flagged the result useless, nothing was injected, and it did not fail.
	test.each([
		{
			label: "an idle wait",
			between: () => turn([{ name: "wait", result: "Wait limit reached.", useless: true }]),
			idle: true,
		},
		{
			label: "a wait that returned something, even repeated text",
			between: () => turn([{ name: "wait", result: "A service finished.", useless: false }]),
			idle: false,
		},
		{
			label: "an idle wait with injected context",
			between: () => ({
				...turn([{ name: "wait", result: "Wait limit reached.", useless: true }]),
				injectedContext: true,
			}),
			idle: false,
		},
		{
			label: "a failed exempt call",
			between: () => turn([{ name: "grep", args: { pattern: "x" }, result: "Invalid regex.", isError: true }]),
			idle: false,
		},
		{
			label: "an idle aliased poll",
			between: () => turn([{ name: "dispatch", result: "Poll completed", useless: true }]),
			idle: true,
			alias: true,
		},
		{
			label: "a non-idle aliased poll",
			between: () => turn([{ name: "dispatch", result: "Poll completed", useless: false }]),
			idle: false,
			alias: true,
		},
	])("$label between identical turns: keeps counting = $idle", ({ between, idle, alias }) => {
		const guard = new ToolCallLoopGuard({
			threshold: 2,
			exemptTools: alias ? ["poll"] : ["wait", "grep"],
			exemptionAlias: alias ? call => (call.name === "dispatch" ? "poll" : undefined) : undefined,
		});
		const pytest = () => turn([bash("pytest")]);
		const counts = [pytest(), between(), pytest(), between(), pytest()].map(t => guard.recordTurn(t)?.count ?? null);
		expect(counts).toEqual(idle ? [null, null, 2, null, 3] : [null, null, null, null, null]);
	});

	test("counts a mixed batch and reports the first non-exempt call", () => {
		const guard = guardOf(2, ["read"]);
		const mixed = (results: boolean) => [
			{ name: "read", args: { path: "a.ts" }, result: results ? "file contents" : undefined },
			bash("echo a", results ? "command output" : undefined),
		];
		expect(guard.recordTurn(turn(mixed(false)))).toBeNull();
		expect(guard.recordTurn(turn(mixed(true)))).toEqual({
			kind: "repeated_tool_call",
			toolName: "bash",
			count: 2,
			resultSummary: "command output",
			argumentsSummary: '{"command":"echo a"}',
		});
	});

	test("reports the non-exempt call in a batch containing an exempt alias", () => {
		const guard = new ToolCallLoopGuard({
			threshold: 2,
			exemptTools: ["poll"],
			exemptionAlias: call => call.arguments.target as string,
		});
		const calls = [
			{ name: "dispatch", args: { target: "poll" } },
			{ name: "dispatch", args: { target: "edit" } },
		];
		expect(guard.recordTurn(turn(calls))).toBeNull();
		expect(guard.recordTurn(turn(calls))).toMatchObject({
			toolName: "dispatch",
			count: 2,
			argumentsSummary: '{"target":"edit"}',
		});
	});

	test("treats reordered parallel calls as the same batch", () => {
		const guard = guardOf(2);
		expect(guard.recordTurn(turn(batchA()))).toBeNull();
		expect(guard.recordTurn(turn(batchA().reverse()))).toMatchObject({ count: 2 });
	});

	test("does not count alternating distinct batches", () => {
		const guard = guardOf(2);
		const turns = [batchA(), [bash("echo b")], batchA(), [bash("echo b")]];
		expect(turns.map(calls => guard.recordTurn(turn(calls)))).toEqual([null, null, null, null]);
	});
});

describe("ToolCallLoopGuard unresolved tool calls (issue #10876)", () => {
	/** Calls naming no tool, each answered `Tool <name> not found`. */
	function missTurn(name: string, args: Record<string, unknown> = {}) {
		const t = turn([{ name, args, result: `Tool ${name} not found`, isError: true }]);
		return { ...t, unresolvedToolCallIds: t.toolResults.map(r => r.toolCallId) };
	}
	const hitTurn = (name: string, args: Record<string, unknown> = {}) => turn([{ name, args, result: "ok" }]);

	test("trips on a streak of unresolved calls that vary in name and arguments", () => {
		const guard = guardOf(3);
		expect(guard.recordTurn(missTurn("wri", { path: "a.txt" }))).toBeNull();
		expect(guard.recordTurn(missTurn("wri", { path: "b.txt" }))).toBeNull();
		expect(guard.recordTurn(missTurn("ed", { path: "c.txt" }))).toEqual({
			kind: "unresolved_tool_call",
			toolName: "ed",
			count: 3,
			resultSummary: "Tool ed not found",
			argumentsSummary: '{"path":"c.txt"}',
		});
		// Still stuck: keeps reporting past the threshold, like the identical-call bound.
		expect(guard.recordTurn(missTurn("ba"))).toMatchObject({ kind: "unresolved_tool_call", count: 4 });
	});

	test("reports identical unresolved calls as unresolved, not as an argument repeat", () => {
		const guard = guardOf(2);
		expect(guard.recordTurn(missTurn("wri"))).toBeNull();
		expect(guard.recordTurn(missTurn("wri"))).toMatchObject({
			kind: "unresolved_tool_call",
			toolName: "wri",
			count: 2,
		});
	});

	test("a resolved call breaks the streak, so a typo then a recovery never trips", () => {
		const guard = guardOf(2);
		const turns = [missTurn("wri"), hitTurn("write"), missTurn("ed"), hitTurn("edit")];
		expect(turns.map(t => guard.recordTurn(t))).toEqual([null, null, null, null]);
	});

	test("a turn mixing an unresolved call with a resolved one breaks the streak", () => {
		const guard = guardOf(2);
		const mixed = turn([
			{ name: "read", args: { path: "a.ts" }, result: "ok" },
			{ name: "ed", result: "Tool ed not found", isError: true },
		]);
		const turns = [
			missTurn("wri"),
			{ ...mixed, unresolvedToolCallIds: [mixed.toolResults[1]!.toolCallId] },
			missTurn("ba"),
		];
		expect(turns.map(t => guard.recordTurn(t))).toEqual([null, null, null]);
	});
});

describe("ToolCallLoopGuard deterministic dispatch failures", () => {
	const missingPrompt = {
		code: "invalid_task_request",
		key: "missing_task_prompt",
		message: "task requires a non-empty prompt",
	};
	const unknownAgent = { ...missingPrompt, key: "unknown_agent_name" };
	let nextToolCallId = 0;

	function toolCall(name: string, args: Record<string, unknown>): ToolCall {
		return { type: "toolCall", id: `dispatch-tc-${nextToolCallId++}`, name, arguments: args };
	}

	function taskResult(toolCallId: string, details?: unknown, isError = true): ToolResultMessage {
		return {
			role: "toolResult",
			toolCallId,
			toolName: "task",
			content: [{ type: "text", text: isError ? "task requires a non-empty prompt" : "done" }],
			details,
			isError,
			timestamp: Date.now(),
		};
	}

	const zeroUsage: AssistantMessage["usage"] = {
		input: 0,
		output: 0,
		cacheRead: 0,
		cacheWrite: 0,
		totalTokens: 0,
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
	};
	function assistantTurn(calls: ToolCall[]): AssistantMessage {
		return {
			role: "assistant",
			content: calls,
			api: "openai-responses",
			provider: "openai",
			model: "test-model",
			usage: zeroUsage,
			stopReason: "toolUse",
			timestamp: Date.now(),
		};
	}

	test("warns once at the threshold and blocks only the same semantic key", () => {
		const guard = new ToolCallLoopGuard({ threshold: 5, exemptTools: [] });
		for (let index = 0; index < 5; index++) {
			// Prose/context/name changes keep the semantic key, so they accumulate.
			guard.observeToolResult({
				toolCallId: `call-${index}`,
				toolName: "task",
				isError: true,
				details: { dispatchFailure: { ...missingPrompt, message: `task requires a prompt (attempt ${index})` } },
			});
		}
		expect(guard.drainDispatchFailureWarnings()).toEqual([
			{
				kind: "repeated_dispatch_failure",
				toolName: "task",
				count: 5,
				code: "invalid_task_request",
				key: "missing_task_prompt",
				message: "task requires a prompt (attempt 4)",
			},
		]);
		expect(guard.blockedDispatchFailure("task", missingPrompt)).toMatchObject({ count: 5 });
		// A corrected field or another tool never matches the warned precondition.
		expect(guard.blockedDispatchFailure("task", unknownAgent)).toBeNull();
		expect(guard.blockedDispatchFailure("task", undefined)).toBeNull();
		expect(guard.blockedDispatchFailure("eval", missingPrompt)).toBeNull();
		// Failures beyond the warned count do not re-warn.
		guard.observeToolResult({
			toolCallId: "call-late",
			toolName: "task",
			isError: true,
			details: { dispatchFailure: missingPrompt },
		});
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
	});

	test("transient failures neither count nor clear the history", () => {
		const guard = new ToolCallLoopGuard({ threshold: 5, exemptTools: [] });
		for (let index = 0; index < 4; index++) {
			guard.observeToolResult({
				toolCallId: `call-${index}`,
				toolName: "task",
				isError: true,
				details: { dispatchFailure: missingPrompt },
			});
		}
		guard.observeToolResult({ toolCallId: "transient", toolName: "task", isError: true, details: undefined });
		guard.observeToolResult({
			toolCallId: "provider-error",
			toolName: "task",
			isError: true,
			details: { error: "ECONNRESET" },
		});
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
		guard.observeToolResult({
			toolCallId: "call-5",
			toolName: "task",
			isError: true,
			details: { dispatchFailure: missingPrompt },
		});
		expect(guard.drainDispatchFailureWarnings()).toMatchObject([{ count: 5, key: "missing_task_prompt" }]);
	});

	test("a successful call of the same tool clears its failure history", () => {
		const guard = new ToolCallLoopGuard({ threshold: 5, exemptTools: [] });
		for (let index = 0; index < 4; index++) {
			guard.observeToolResult({
				toolCallId: `call-${index}`,
				toolName: "task",
				isError: true,
				details: { dispatchFailure: missingPrompt },
			});
		}
		guard.observeToolResult({ toolCallId: "ok", toolName: "task", isError: false, details: { executed: true } });
		for (let index = 0; index < 4; index++) {
			guard.observeToolResult({
				toolCallId: `again-${index}`,
				toolName: "task",
				isError: true,
				details: { dispatchFailure: missingPrompt },
			});
		}
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
		guard.observeToolResult({
			toolCallId: "again-5",
			toolName: "task",
			isError: true,
			details: { dispatchFailure: missingPrompt },
		});
		expect(guard.drainDispatchFailureWarnings()).toMatchObject([{ count: 5 }]);
	});

	test("ignores malformed dispatch failure details", () => {
		const guard = new ToolCallLoopGuard({ threshold: 1, exemptTools: [] });
		for (const details of [
			{ dispatchFailure: { code: "invalid_task_request", key: "missing_task_prompt" } },
			{ dispatchFailure: { code: "", key: "missing_task_prompt", message: "no code" } },
			{ dispatchFailure: "invalid_task_request" },
			{ dispatchFailure: null },
		]) {
			guard.observeToolResult({
				toolCallId: `bad-${JSON.stringify(details)}`,
				toolName: "task",
				isError: true,
				details,
			});
		}
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
		guard.observeToolResult({
			toolCallId: "valid",
			toolName: "task",
			isError: true,
			details: { dispatchFailure: missingPrompt },
		});
		expect(guard.drainDispatchFailureWarnings()).toMatchObject([{ count: 1, key: "missing_task_prompt" }]);
	});

	test("counts one result once when the after hook and the turn sweep both see it", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const result = taskResult("task-call", { dispatchFailure: missingPrompt });
		guard.observeToolResult({
			toolCallId: result.toolCallId,
			toolName: result.toolName,
			isError: result.isError,
			details: result.details,
		});
		guard.recordTurn({ message: assistantTurn([toolCall("task", { prompt: "ship it" })]), toolResults: [result] });
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
		guard.observeToolResult({
			toolCallId: "task-call-2",
			toolName: "task",
			isError: true,
			details: { dispatchFailure: missingPrompt },
		});
		expect(guard.drainDispatchFailureWarnings()).toMatchObject([{ count: 2, key: "missing_task_prompt" }]);
	});

	test("reads deterministic failures from completed turn results", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		guard.recordTurn({
			message: assistantTurn([toolCall("task", { prompt: "first wording" })]),
			toolResults: [taskResult("turn-1", { dispatchFailure: missingPrompt })],
		});
		guard.recordTurn({
			message: assistantTurn([toolCall("task", { prompt: "reworded request" })]),
			toolResults: [taskResult("turn-2", { dispatchFailure: missingPrompt })],
		});
		expect(guard.drainDispatchFailureWarnings()).toMatchObject([
			{ toolName: "task", count: 2, key: "missing_task_prompt" },
		]);
	});

	test("blocks the identical warned batch once and stops counting its blocked turn", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: ["wait"] });
		const batch: ToolCall[] = [
			{ type: "toolCall", id: "b1", name: "bash", arguments: { command: "pytest -q" } },
			{ type: "toolCall", id: "b2", name: "read", arguments: { path: "a.ts" } },
		];
		const turn = (calls: ToolCall[]) => ({ message: assistantTurn(calls), toolResults: [] });
		expect(guard.recordTurn(turn(batch))).toBeNull();
		expect(guard.recordTurn(turn(batch))).toMatchObject({ toolName: "bash", count: 2 });
		expect(guard.blockedRepeatedBatch(batch)).toEqual({ toolName: "bash", count: 2 });
		// The stopped batch produced no execution, so its turn earns no second warning.
		expect(
			guard.recordTurn({
				message: assistantTurn(batch),
				toolResults: [taskResult("b1", { unexecuted: true }), taskResult("b2", { unexecuted: true })],
			}),
		).toBeNull();
		// Changed arguments and exempt-only batches are never blocked.
		expect(
			guard.blockedRepeatedBatch([
				{ type: "toolCall", id: "b3", name: "bash", arguments: { command: "pytest -q --maxfail=1" } },
				batch[1]!,
			]),
		).toBeNull();
		expect(
			guard.blockedRepeatedBatch([{ type: "toolCall", id: "b4", name: "wait", arguments: { timeout: 5 } }]),
		).toBeNull();
	});

	test("reset clears batches and deterministic failure history", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const batch: ToolCall[] = [{ type: "toolCall", id: "b1", name: "bash", arguments: { command: "pytest -q" } }];
		guard.recordTurn({ message: assistantTurn(batch), toolResults: [] });
		guard.recordTurn({ message: assistantTurn(batch), toolResults: [] });
		for (let index = 0; index < 2; index++) {
			guard.observeToolResult({
				toolCallId: `call-${index}`,
				toolName: "task",
				isError: true,
				details: { dispatchFailure: missingPrompt },
			});
		}
		expect(guard.blockedRepeatedBatch(batch)).not.toBeNull();
		expect(guard.blockedDispatchFailure("task", missingPrompt)).not.toBeNull();
		guard.drainDispatchFailureWarnings();
		guard.reset();
		expect(guard.blockedRepeatedBatch(batch)).toBeNull();
		expect(guard.blockedDispatchFailure("task", missingPrompt)).toBeNull();
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
	});

	test("stops blocking once the batch sequence moves on", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const repeated = [toolCall("bash", { command: "echo a" })];
		guard.recordTurn({ message: assistantTurn(repeated), toolResults: [] });
		guard.recordTurn({ message: assistantTurn(repeated), toolResults: [] });
		expect(guard.blockedRepeatedBatch(repeated)).not.toBeNull();
		// The model changed approach: the warned batch is no longer the next one.
		guard.recordTurn({ message: assistantTurn([toolCall("bash", { command: "echo b" })]), toolResults: [] });
		expect(guard.blockedRepeatedBatch(repeated)).toBeNull();
	});

	test("a successful call clears its warned exact batch", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const repeated = [toolCall("bash", { command: "echo a" })];
		guard.recordTurn({ message: assistantTurn(repeated), toolResults: [] });
		guard.recordTurn({ message: assistantTurn(repeated), toolResults: [] });
		expect(guard.blockedRepeatedBatch(repeated)).not.toBeNull();
		guard.observeToolResult({ toolCallId: "later-success", toolName: "bash", isError: false, details: {} });
		expect(guard.blockedRepeatedBatch(repeated)).toBeNull();
	});

	test("a leading successful call does not hide a later deterministic failure in the batch", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const batch = () => {
			const bash = toolCall("bash", { command: "pwd" });
			const task = toolCall("task", { batch: [{ agent: "task", task: "x" }] });
			const results: ToolResultMessage[] = [
				{
					role: "toolResult",
					toolCallId: bash.id,
					toolName: "bash",
					content: [{ type: "text", text: "/tmp" }],
					isError: false,
					timestamp: Date.now(),
				},
				taskResult(task.id, { dispatchFailure: missingPrompt }),
			];
			return { bash, task, results };
		};

		const first = batch();
		expect(
			guard.recordTurn({ message: assistantTurn([first.bash, first.task]), toolResults: first.results }),
		).toBeNull();
		const second = batch();
		expect(
			guard.recordTurn({ message: assistantTurn([second.bash, second.task]), toolResults: second.results }),
		).toMatchObject({ kind: "repeated_tool_call", toolName: "bash", count: 2 });

		// With the task precondition fixed, the byte-identical batch must dispatch
		// even though the reported (first) call is the successful bash call.
		const reissued = batch();
		expect(guard.blockedRepeatedBatch([reissued.bash, reissued.task])).toBeNull();
		expect(guard.blockedDispatchFailure("task", undefined)).toBeNull();
		expect(guard.blockedDispatchFailure("task", missingPrompt)).toMatchObject({ count: 2 });
	});

	test("a structured rejection never hard-stops identical calls once the precondition clears", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const first = toolCall("task", { prompt: "same request" });
		guard.recordTurn({
			message: assistantTurn([first]),
			toolResults: [taskResult(first.id, { dispatchFailure: missingPrompt })],
		});
		const second = toolCall("task", { prompt: "same request" });
		expect(
			guard.recordTurn({
				message: assistantTurn([second]),
				toolResults: [taskResult(second.id, { dispatchFailure: missingPrompt })],
			}),
		).toMatchObject({ kind: "repeated_tool_call", count: 2 });
		expect(guard.drainDispatchFailureWarnings()).toHaveLength(1);

		// Same arguments, but the tool now reports no precondition failure: the
		// exact path is owned by the (cleared) semantic state, so it must allow.
		const reissued = toolCall("task", { prompt: "same request" });
		guard.recordDispatchedArgs(reissued.id, { prompt: "same request" });
		expect(guard.blockedRepeatedBatch([reissued])).toBeNull();
		expect(guard.blockedDispatchFailure("task", undefined)).toBeNull();
		// While the same precondition still fails, the semantic path still blocks.
		expect(guard.blockedDispatchFailure("task", missingPrompt)).toMatchObject({ count: 2 });
	});

	test("exempt tools never earn deterministic hard stops", () => {
		const guard = new ToolCallLoopGuard({ threshold: 1, exemptTools: ["wait"] });
		guard.observeToolResult({
			toolCallId: "wait-1",
			toolName: "wait",
			isError: true,
			details: { dispatchFailure: missingPrompt },
		});
		expect(guard.drainDispatchFailureWarnings()).toEqual([]);
		expect(guard.blockedDispatchFailure("wait", missingPrompt)).toBeNull();
	});

	test("compares the arguments that actually dispatch, not the raw model arguments", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const first = toolCall("bash", { command: "echo a" });
		guard.recordDispatchedArgs(first.id, { command: "echo a", timeout: 120 });
		expect(guard.recordTurn({ message: assistantTurn([first]), toolResults: [] })).toBeNull();
		const second = toolCall("bash", { command: "echo a" });
		guard.recordDispatchedArgs(second.id, { command: "echo a", timeout: 120 });
		expect(guard.recordTurn({ message: assistantTurn([second]), toolResults: [] })).toMatchObject({ count: 2 });

		const reissued = toolCall("bash", { command: "echo a" });
		guard.recordDispatchedArgs(reissued.id, { command: "echo a", timeout: 120 });
		expect(guard.hasAllDispatchedArgs([reissued])).toBe(true);
		expect(guard.blockedRepeatedBatch([reissued])).toMatchObject({ toolName: "bash", count: 2 });
		// An extension repair on the prepared call changes what dispatches.
		guard.recordDispatchedArgs(reissued.id, { command: "echo repaired", timeout: 120 });
		expect(guard.blockedRepeatedBatch([reissued])).toBeNull();
	});

	test("holds the exact stop until every call's final arguments are prepared", () => {
		const guard = new ToolCallLoopGuard({ threshold: 2, exemptTools: [] });
		const warned: ToolCall[] = [
			{ type: "toolCall", id: "warned-bash", name: "bash", arguments: { command: "pwd" } },
			{ type: "toolCall", id: "warned-read", name: "read", arguments: { path: "a.ts" } },
		];
		guard.recordTurn({ message: assistantTurn(warned), toolResults: [] });
		expect(guard.recordTurn({ message: assistantTurn(warned), toolResults: [] })).toMatchObject({ count: 2 });

		const first: ToolCall = { type: "toolCall", id: "prepared-bash", name: "bash", arguments: { command: "pwd" } };
		const second: ToolCall = { type: "toolCall", id: "prepared-read", name: "read", arguments: { path: "a.ts" } };
		guard.recordDispatchedArgs(first.id, { command: "pwd" });
		expect(guard.hasAllDispatchedArgs([first, second])).toBe(false);
		// The later call's extension repair changes what actually dispatches.
		guard.recordDispatchedArgs(second.id, { path: "repaired.ts" });
		expect(guard.hasAllDispatchedArgs([first, second])).toBe(true);
		expect(guard.blockedRepeatedBatch([first, second])).toBeNull();

		// Without a repair the fully prepared identical batch still hard-stops.
		const plainFirst: ToolCall = { type: "toolCall", id: "plain-bash", name: "bash", arguments: { command: "pwd" } };
		const plainSecond: ToolCall = { type: "toolCall", id: "plain-read", name: "read", arguments: { path: "a.ts" } };
		guard.recordDispatchedArgs(plainFirst.id, { command: "pwd" });
		guard.recordDispatchedArgs(plainSecond.id, { path: "a.ts" });
		expect(guard.blockedRepeatedBatch([plainFirst, plainSecond])).toMatchObject({ toolName: "bash", count: 2 });
	});
});
