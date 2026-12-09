import { afterAll, describe, expect, it } from "bun:test";
import * as path from "node:path";
import { type } from "@reverse/reversetype";
import type { AgentToolResult } from "@reverse/agent";
import { validateToolArguments } from "@reverse/ai";
import { Settings } from "@reverse/coding-agent/config/settings";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import {
	markdownToPhases,
	nextActionableTask,
	resolveTodoMarkdownPath,
	TODO_EXECUTION_SNAPSHOT_CUSTOM_TYPE,
	TodoTool,
	phasesToMarkdown,
	type ToolSession,
} from "@reverse/coding-agent/tools";
import { evaluateToolSemanticOutcome } from "@reverse/coding-agent/tools/todo";
import { TodoTracker } from "@reverse/coding-agent/session/todo-tracker";
import {
	selectCollapsedTodos,
	TODO_STRIKE_FRAME_MS,
	TODO_STRIKE_HOLD_FRAMES,
	TODO_STRIKE_TOTAL_FRAMES,
	type TodoItem,
	type TodoPhase,
	type TodoStatus,
	type TodoToolDetails,
	todoMatchesAnyDescription,
} from "@reverse/coding-agent/tools/details/todo";
import { createTestTerminal, type TestTerminal } from "@reverse/tui/testing/terminal";
import { loadThemeSync } from "@reverse/tui/theme/loader";
import { currentTheme, setCurrentTheme } from "@reverse/tui/theme/runtime";
import { toolText } from "../helpers/tool-text";
import { ToolBlock, ToolCall, type ToolCallResult } from "../../src/ui/transcript/tool-block";
import { toolCall } from "../helpers/tool-text";

const restoreTheme = currentTheme();
afterAll(() => setCurrentTheme(restoreTheme));

type TodoResult = AgentToolResult<TodoToolDetails>;

function setup(initial: TodoPhase[] = []) {
	let phases = initial;
	const session: ToolSession = {
		cwd: "/tmp/test",
		hasUI: false,
		getSessionFile: () => null,
		getSessionSpawns: () => "*",
		settings: Settings.isolated(),
		getTodoPhases: () => phases,
		setTodoPhases: next => {
			phases = next;
		},
	};
	const tool = new TodoTool(session);
	const run = (args: Record<string, unknown>) => tool.execute("call", args as never);
	return { session, tool, run };
}

/** A tool whose list was initialized from `{ phase: items }`. */
async function init(list: Record<string, string[]>) {
	const ctx = setup();
	await ctx.run({ op: "init", list: Object.entries(list).map(([phase, items]) => ({ phase, items })) });
	return ctx;
}

const text = (result: TodoResult) => result.content.map(part => (part.type === "text" ? part.text : "")).join("\n");
const statuses = (result: TodoResult) => result.details?.phases.flatMap(phase => phase.tasks.map(task => task.status));
const layout = (phases: TodoPhase[] | undefined) =>
	phases?.map(phase => [phase.name, phase.tasks.map(task => task.content)]);
const pending = (content: string): TodoItem => ({ content, status: "pending" });

const DARK = loadThemeSync("dark");

/** A todo call's transcript card on a 120-column terminal (clock at 0; `tick` advances the strike). */
function todoCard(call: ToolCall): TestTerminal {
	return createTestTerminal(() => ({ main: ToolBlock({ call }) }), { columns: 120, rows: 80, theme: DARK, now: 0 });
}

function rows(call: ToolCall): string {
	const term = todoCard(call);
	try {
		return term.rows().join("\n");
	} finally {
		term.dispose();
	}
}

/** The card's rows (escapes kept) for a result, `args` the call's (undefined: a rebuilt transcript without them). */
const resultRows = (result: ToolCallResult, expanded: boolean, args?: unknown) =>
	rows(toolCall({ name: "todo", args, result, expanded }));
/** The card's rows (escapes kept) while the call's args still stream. */
const callRows = (args: unknown) => rows(new ToolCall({ id: "call-1", name: "todo", args }));

describe("resolveTodoMarkdownPath", () => {
	const cwd = path.resolve("tmp", "todo-workspace");

	it.each([
		["", "TODO.md"],
		['"my todos.md"', "my todos.md"],
	])("resolves %j under cwd", (input, file) => {
		expect(resolveTodoMarkdownPath(input, cwd)).toBe(path.join(cwd, file));
	});

	it("rejects internal URL schemes", () => {
		expect(() => resolveTodoMarkdownPath("agent://todo", cwd)).toThrow("internal scheme");
	});
});

describe("nextActionableTask", () => {
	it.each([
		["prefers in-progress across phases", "pending", "in_progress", "second"],
		["falls back to the first pending task", "completed", "pending", "second"],
		["picks the first pending task in order", "pending", "pending", "first"],
	] as const)("%s", (_label, first, second, expected) => {
		const phases: TodoPhase[] = [
			{ name: "A", tasks: [{ content: "first", status: first }] },
			{ name: "B", tasks: [{ content: "second", status: second }] },
		];
		expect(nextActionableTask(phases)?.content).toBe(expected);
	});
});

describe("markdownToPhases (/todo edit)", () => {
	it("parses the [!] blocked checklist marker", () => {
		const { phases, errors } = markdownToPhases("# Work\n- [!] a\n- [ ] b\n");
		expect(errors).toEqual([]);
		expect(phases[0]?.tasks).toEqual([
			{ content: "a", status: "blocked" },
			{ content: "b", status: "in_progress" },
		]);
	});

	it("parses checklist items with backslash-escaped brackets (#9188)", () => {
		const { phases, errors } = markdownToPhases("# Todos\n* \\[x] first\n- \\[ \\] second\n  \n  + \\[/\\] third");
		expect(errors).toEqual([]);
		expect(phases[0]?.tasks).toEqual([
			{ content: "first", status: "completed" },
			{ content: "second", status: "pending" },
			{ content: "third", status: "in_progress" },
		]);
	});
});

describe("TodoTool operations", () => {
	it("auto-starts the first task and promotes the next on done", async () => {
		const { run } = setup();
		const initial = await run({ op: "init", list: [{ phase: "Execution", items: ["status", "diagnostics"] }] });
		expect(statuses(initial)).toEqual(["in_progress", "pending"]);
		expect(text(initial)).toContain("Remaining items (2):");
		expect(text(initial)).toContain("status [in_progress] (Execution)");
		expect(text(initial)).toContain("diagnostics [pending] (Execution)");

		const done = await run({ op: "done", task: "status" });
		expect(statuses(done)).toEqual(["completed", "in_progress"]);
		expect(done.details?.completedTasks).toEqual([{ phase: "Execution", content: "status" }]);
		expect(text(done)).toContain("Remaining items (1):");
		expect(text(done)).toContain("diagnostics [in_progress] (Execution)");
		expect(text(await run({ op: "done", task: "diagnostics" }))).toContain("Remaining items: none.");
	});

	it.each([
		["flat items", { op: "init", items: [{ phase: "Investigate", items: ["find usage"] }, "write issue"] }],
		[
			"nested list items",
			{ op: "init", list: [{ phase: "Investigate", items: [{ task: "find usage" }, "write issue"] }] },
		],
	])("rejects non-string init task entries in %s", async (_label, args) => {
		const { session, tool } = setup();
		const params = validateToolArguments(tool, { type: "toolCall", id: "call-1", name: "todo", arguments: args });
		const result = await tool.execute("call-1", tool.parameters.assert(params));
		expect(result.isError).toBe(true);
		expect(text(result)).toContain("must be plain strings");
		expect(session.getTodoPhases?.()).toEqual([]);
	});

	it("starts a task out of order, demoting the current one across phases", async () => {
		const { run } = await init({ A: ["a1", "a2"], B: ["b1"] });
		const result = await run({ op: "start", task: "b1" });
		expect(statuses(result)).toEqual(["pending", "pending", "in_progress"]);
		expect(result.details?.op).toBe("start");
	});

	it("applies done and rm to every task in an array across phases", async () => {
		const { run } = await init({ A: ["a1", "a2"], B: ["b1", "b2"] });
		const done = await run({ op: "done", task: ["a1", "b1"] });
		expect(done.isError).toBeUndefined();
		expect(done.details?.completedTasks).toEqual([
			{ phase: "A", content: "a1" },
			{ phase: "B", content: "b1" },
		]);
		expect(statuses(done)).toEqual(["completed", "in_progress", "completed", "pending"]);

		const removed = await run({ op: "rm", task: ["a2", "b2"] });
		expect(layout(removed.details?.phases)).toEqual([
			["A", ["a1"]],
			["B", ["b1"]],
		]);
	});

	it("splits a flattened task string like a path list, preferring verbatim content", async () => {
		const { run } = await init({ A: ["Fix foo, bar", "a1", "a2", "a3"] });
		expect(statuses(await run({ op: "done", task: "Fix foo, bar" }))).toEqual([
			"completed",
			"in_progress",
			"pending",
			"pending",
		]);
		expect(text(await run({ op: "done", task: "a2; nope" }))).toContain('Errors: Task "nope" not found');
		expect(statuses(await run({ op: "done", task: " a1  a2 " }))).toEqual([
			"completed",
			"completed",
			"completed",
			"in_progress",
		]);
		expect(statuses(await run({ op: "drop", task: '"a3",' }))).toEqual([
			"completed",
			"completed",
			"completed",
			"abandoned",
		]);
	});

	it("rejects a task array with a missing entry, or more than one task to start, without changing state", async () => {
		const { run } = await init({ A: ["a1", "a2", "a3"] });
		const before: TodoStatus[] = ["in_progress", "pending", "pending"];
		const missing = await run({ op: "done", task: ["a2", "nope"] });
		expect(missing.isError).toBe(true);
		expect(text(missing)).toContain('Task "nope" not found');
		expect(statuses(missing)).toEqual(before);

		const start = await run({ op: "start", task: ["a2", "a3"] });
		expect(start.isError).toBe(true);
		expect(statuses(start)).toEqual(before);
	});

	it("appends to the active phase unless an explicit phase overrides it", async () => {
		const { session, run } = await init({ A: ["a1", "a2"], B: ["b1"] });
		const first = await run({ op: "append", items: ["a3"] });
		expect(first.isError).toBeUndefined();
		expect(layout(first.details?.phases)).toEqual([
			["A", ["a1", "a2", "a3"]],
			["B", ["b1"]],
		]);

		await run({ op: "start", task: "b1" });
		const second = await run({ op: "append", items: ["b2"] });
		expect(second.details?.phases[1]?.tasks).toEqual([
			expect.objectContaining({ content: "b1", status: "in_progress" }),
			expect.objectContaining({ content: "b2", status: "pending" }),
		]);

		await run({ op: "append", phase: "A", items: ["a4"] });
		expect(layout(session.getTodoPhases?.())).toEqual([
			["A", ["a1", "a2", "a3", "a4"]],
			["B", ["b1", "b2"]],
		]);
	});

	it("uses the first pending phase when no task is active, skipping closed phases", async () => {
		const { run } = setup([
			{ name: "Done", tasks: [{ content: "wait", status: "completed" }] },
			{ name: "Next", tasks: [pending("next")] },
			{ name: "Later", tasks: [pending("later")] },
		]);
		const result = await run({ op: "append", items: ["new"] });
		expect(result.details?.phases).toEqual([
			{ name: "Done", tasks: [expect.objectContaining({ content: "wait", status: "completed" })] },
			{
				name: "Next",
				tasks: [
					expect.objectContaining({ content: "next", status: "in_progress" }),
					expect.objectContaining({ content: "new", status: "pending" }),
				],
			},
			{ name: "Later", tasks: [expect.objectContaining({ content: "later", status: "pending" })] },
		]);
	});

	it("appends to the last phase after completion without reopening completed work", async () => {
		const { run } = await init({ A: ["a1"], B: ["b1"] });
		await run({ op: "done", task: ["a1", "b1"] });
		const result = await run({ op: "append", items: ["b2"] });
		expect(result.details?.phases).toEqual([
			{ name: "A", tasks: [expect.objectContaining({ content: "a1", status: "completed" })] },
			{
				name: "B",
				tasks: [
					expect.objectContaining({ content: "b1", status: "completed" }),
					expect.objectContaining({ content: "b2", status: "in_progress" }),
				],
			},
		]);
	});

	it("creates a Tasks phase for an empty list that subsequent phaseless appends reuse", async () => {
		const { session, run } = setup();
		expect((await run({ op: "append", items: ["first"] })).isError).toBeUndefined();
		expect((await run({ op: "append", items: ["second"] })).isError).toBeUndefined();
		expect(session.getTodoPhases?.()).toEqual([
			{
				name: "Tasks",
				tasks: [
					expect.objectContaining({ content: "first", status: "in_progress" }),
					expect.objectContaining({ content: "second", status: "pending" }),
				],
			},
		]);
	});

	it("creates a phase when append targets a missing phase", async () => {
		const { run } = await init({ Work: ["First"] });
		const result = await run({ op: "append", phase: "Cleanup", items: ["Remove dead code"] });
		expect(layout(result.details?.phases)).toEqual([
			["Work", ["First"]],
			["Cleanup", ["Remove dead code"]],
		]);
	});

	it.each<[string, TodoStatus[]]>([
		["done", ["completed", "completed", "in_progress"]],
		["drop", ["abandoned", "abandoned", "in_progress"]],
	])("%s closes every task in a phase", async (op, expected) => {
		const { run } = await init({ Work: ["First", "Second"], Later: ["Third"] });
		expect(statuses(await run({ op, phase: "Work" }))).toEqual(expected);
	});

	it("refuses done and rm that name no task, and reads items as the tasks", async () => {
		const { run } = await init({ Work: ["First", "Second", "Third"] });
		expect((await run({ op: "rm" })).isError).toBe(true);
		expect((await run({ op: "done" })).isError).toBe(true);
		expect(statuses(await run({ op: "done", items: ["Second"] }))).toEqual(["in_progress", "completed", "pending"]);
	});

	it("view echoes state without mutating it, and reports an empty list", async () => {
		const { session, run } = setup([{ name: "Work", tasks: [pending("First"), pending("Second")] }]);
		const result = await run({ op: "view" });
		expect(statuses(result)).toEqual(["pending", "pending"]);
		expect(session.getTodoPhases?.()?.[0]?.tasks.map(task => task.status)).toEqual(["pending", "pending"]);
		expect(text(result)).toContain("First");
		expect(text(result)).toContain("Second");

		const empty = await setup().run({ op: "view" });
		expect(empty.isError).toBeUndefined();
		expect(text(empty)).toContain("Todo list is empty.");
	});
});

describe("TodoTool lenient argument shapes", () => {
	it("names an empty init phase Tasks so append can target it", async () => {
		for (const args of [
			{ op: "init", phase: "", items: ["First"] },
			{ op: "init", list: [{ phase: "", items: ["First"] }] },
		]) {
			const { run } = setup();
			await run(args);
			const appended = await run({ op: "append", phase: "Tasks", items: ["Second"] });
			expect(appended.isError).toBeUndefined();
			expect(layout(appended.details?.phases)).toEqual([["Tasks", ["First", "Second"]]]);
		}
	});

	const work: TodoPhase[] = [{ name: "Work", tasks: [{ content: "First", status: "in_progress" }] }];
	const stale: TodoPhase[] = [{ name: "Old", tasks: [pending("Stale")] }];
	it.each<[Record<string, unknown>, TodoPhase[], "init" | "append", (string | string[])[][]]>([
		[{ op: "init", items: ["A", "B"] }, [], "init", [["Tasks", ["A", "B"]]]],
		[{ op: "init", phase: "Cleanup", items: ["A"] }, [], "init", [["Cleanup", ["A"]]]],
		// #17346: an empty placeholder list falls back to flat items; a non-empty one wins over them.
		[{ op: "init", list: [], items: ["A"] }, stale, "init", [["Tasks", ["A"]]]],
		[{ op: "init", list: [{ phase: "W", items: ["L"] }], items: ["I"] }, [], "init", [["W", ["L"]]]],
		// Missing op: inferred for unambiguous shapes.
		[{ list: [{ phase: "Fixes", items: ["A"] }] }, [], "init", [["Fixes", ["A"]]]],
		[{ phase: "Work", items: ["Second"] }, work, "append", [["Work", ["First", "Second"]]]],
		[{ items: ["Only"] }, [], "init", [["Tasks", ["Only"]]]],
	])("accepts %j", async (args, initial, op, expected) => {
		const result = await setup(initial).run(args);
		expect(result.isError).toBeUndefined();
		expect(result.details?.op).toBe(op);
		expect(layout(result.details?.phases)).toEqual(expected);
	});

	it.each([
		[{ op: "init" }, ["Missing list for init operation"]],
		[{ op: "init", tasks: ["a", "b"] }, ['unknown field "tasks"', 'list: [{"phase"']],
		[
			{
				op: "init",
				list: [
					{ phase: "", items: ["A"] },
					{ phase: "Tasks", items: ["B"] },
				],
			},
			['Duplicate phase "Tasks"'],
		],
		[{ task: "Something" }, ["Invalid todo arguments", "op"]],
		[{ items: ["Second"] }, []], // ambiguous with existing todos: replace or append
		[{ op: "append", phase: "Work", items: [] }, ["Missing items for append operation"]],
	] as const)("errors on %j without changing state", async (args, messages) => {
		const { session, run } = setup(work);
		const result = await run(args);
		expect(result.isError).toBe(true);
		for (const message of messages) expect(text(result)).toContain(message);
		expect(session.getTodoPhases?.()).toEqual(work);
	});

	it("keeps op required and tolerates stray empty items at the schema boundary, deferring to execute", () => {
		const { tool } = setup();
		expect(tool.parameters({ list: [{ phase: "Fixes", items: ["One"] }] }) instanceof type.errors).toBe(true);
		expect(tool.parameters({ op: "view", items: [] }) instanceof type.errors).toBe(false);
		expect(tool.lenientArgValidation).toBe(true);
	});
});

describe("todoMatchesAnyDescription", () => {
	it.each([
		["  Sonnet  #1: AGENTS Audit  ", ["sonnet #1: agents audit"], true],
		["Sonnet #2: shallow bug scan of diff", ["Sonnet #2"], true],
		["Sonnet #3", ["Sonnet #3: git blame / history check"], true],
		["Fix", ["Fix the auth module bug"], false],
		["Fix the auth module bug", ["Fix"], false],
		["", ["Sonnet #1"], false],
		["Sonnet #1", [""], false],
		["Sonnet #1", [], false],
		["Sonnet #2: shallow bug scan", ["unrelated agent task", "Sonnet #2", "Sonnet #3"], true],
		["Sonnet #2: shallow bug scan", ["Reviewer1AgentsAdherence", "git blame"], false],
		["Audit integration site in renderTodoList", ["Audit integration site in #renderTodoList"], true],
		["Audit AGENTS.md compliance", ["Audit AGENTS md compliance"], true],
	])("%j vs %j → %p", (todo, descriptions, expected) => {
		expect(todoMatchesAnyDescription(todo, descriptions)).toBe(expected);
	});
});

describe("todo result card", () => {
	it("renders completed tasks as checked before revealing strikethrough", async () => {
		const { run } = await init({ Execution: ["finish"] });
		const result = await run({ op: "done", task: "finish" });
		const term = todoCard(toolCall({ name: "todo", args: { op: "done", task: "finish" }, result, expanded: true }));
		try {
			expect(Bun.stripANSI(term.rows().join("\n"))).toContain("finish");
			expect(term.rows().join("\n")).not.toContain("\x1b[9m");
			term.tick(TODO_STRIKE_FRAME_MS * (TODO_STRIKE_HOLD_FRAMES + 1));
			expect(Bun.stripANSI(term.rows().join("\n"))).toContain("finish");
			expect(term.rows().join("\n")).toContain("\x1b[9m");
		} finally {
			term.dispose();
		}
	});

	/** `done a1` keeps the active task inside Alpha (auto-promotes a2), leaving Beta and Gamma untouched. */
	async function threePhaseAfterDone() {
		const { run } = await init({ Alpha: ["a1", "a2"], Beta: ["b1", "b2"], Gamma: ["c1", "c2"] });
		return run({ op: "done", task: "a1" });
	}
	const doneArgs = { op: "done", task: "a1" };

	it("collapses untouched phases to a summary while expanding the active phase (#5873)", async () => {
		const rendered = Bun.stripANSI(resultRows(await threePhaseAfterDone(), false, doneArgs));
		for (const shown of ["a1", "a2", "I. Alpha  1/2", "II. Beta", "III. Gamma", "0/2"]) {
			expect(rendered).toContain(shown);
		}
		for (const hidden of ["b1", "b2", "c1", "c2"]) expect(rendered).not.toContain(hidden);
	});

	it("derives the active phase from in_progress/completed signals when call args are unavailable", async () => {
		const rendered = Bun.stripANSI(resultRows(await threePhaseAfterDone(), false));
		expect(rendered).toContain("a2");
		expect(rendered).not.toContain("b1");
		expect(rendered).not.toContain("c1");
	});

	it("shows every phase fully without blank separators when expanded", async () => {
		const rendered = Bun.stripANSI(resultRows(await threePhaseAfterDone(), true, doneArgs));
		for (const task of ["b1", "b2", "c1", "c2"]) expect(rendered).toContain(task);
		const lines = rendered.split("\n").filter(line => line.trim() !== "");
		const inner = lines.slice(1, -1).map(line => line.replace(/^│/, "").replace(/│\s*$/, "").trim());
		expect(inner.every(line => line.length > 0)).toBe(true);
	});

	it("sweeps the just-completed row's strike in the collapsed view", async () => {
		const term = todoCard(toolCall({ name: "todo", args: doneArgs, result: await threePhaseAfterDone() }));
		const strikeSpan = (): string => /\x1b\[9m(.*?)\x1b\[29m/.exec(term.rows().join("\n"))?.[1] ?? "";
		try {
			expect(strikeSpan()).toBe("");
			term.tick(TODO_STRIKE_FRAME_MS * TODO_STRIKE_TOTAL_FRAMES);
			expect(strikeSpan()).toBe("a1");
		} finally {
			term.dispose();
		}
	});
});

describe("selectCollapsedTodos walking viewport (#5873)", () => {
	const mk = (n: number, inProgress: number[] = []): TodoItem[] =>
		Array.from({ length: n }, (_, i) => ({
			content: `Task ${i + 1}`,
			status: inProgress.includes(i + 1) ? "in_progress" : "pending",
		}));
	const names = (...ns: number[]) => ns.map(n => `Task ${n}`);
	const first = (n: number) => mk(n).map(task => task.content);
	const upTo = (n: number) => (task: TodoItem) => Number(task.content.slice(5)) <= n;
	const only =
		(...ns: number[]) =>
		(task: TodoItem) =>
			ns.includes(Number(task.content.slice(5)));
	const done = (content: string, status: TodoStatus = "completed"): TodoItem => ({ content, status });
	const cur: TodoItem = { content: "cur", status: "in_progress" };
	const next = pending("next");

	it.each<[string, TodoItem[], string[], string, ((task: TodoItem) => boolean)?, number?]>([
		["starts at the in-progress task", mk(14, [6]), names(6, 7, 8, 9, 10, 11, 12, 13), "… 6 more todos", only(), 8],
		["leads with the last closed task", [done("a"), done("b", "abandoned"), cur, next], ["b", "cur", "next"], ""],
		["keeps an out-of-order completion as the lead", [cur, next, done("early")], ["early", "cur", "next"], ""],
		["adds the closed lead on top of the open cap", [done("closed"), ...mk(5, [1])], ["closed", ...first(5)], ""],
		["puts matched todos first in todo order", mk(14), names(3, 9, 4, 5, 6), "… 9 more todos", only(3, 9)],
		["caps active todos and counts hidden actives", mk(10), first(5), "… 2 more active todos", upTo(7)],
		["keeps a summary when actives fill the cap (#5878)", mk(7), first(5), "… 2 more todos", upTo(5)],
		["keeps a summary when one active overflows", mk(8), first(5), "… 1 more active todo", upTo(6)],
		["shows a lone hidden pending todo instead of a summary", mk(6, [1]), first(6), ""],
		["shows a lone hidden active todo instead of a summary", mk(6), first(6), "", () => true],
		["returns the whole open set when it fits", mk(3, [2]), first(3), ""],
		["falls back to closed tasks without open work", [done("a"), done("b")], ["a", "b"], ""],
	])("%s", (_label, tasks, expected, summary, matched = () => false, cap = 5) => {
		const selection = selectCollapsedTodos(tasks, matched, cap);
		expect(selection.items.map(task => task.content)).toEqual(expected);
		expect(selection.summary).toBe(summary);
	});
});

describe("todo call card", () => {
	const legacy = {
		ops: [
			{ op: "init", items: ["a", "b", "c"] },
			{ op: "done", task: "a" },
			{ op: "append", phase: "Cleanup", items: ["d"] },
		],
	};
	// #2005: the renderer runs on every streaming delta; malformed partial args must not crash it.
	it.each([
		[{ op: 1 }, []],
		[{ op: "append", phase: "Work", items: "Second" }, []],
		[{ ops: '[{"op":"init"' }, []],
		[{ op: "init", items: ["a", "b", "c"] }, ["init", "3 items"]],
		[legacy, ["init", "3 items", "done", "append", "Cleanup", "1 item"]],
	])("renders %j without throwing", (args, expected) => {
		const rendered = Bun.stripANSI(callRows(args));
		for (const fragment of expected) expect(rendered).toContain(fragment);
	});
});

describe("todo card sanitization", () => {
	// Mirrored provider snapshots and streaming args are interpolated into terminal output;
	// control sequences and tabs (which punch holes in bordered output) must not survive.
	const ESC = "\u001b[2J";
	const BEL = "\u0007";
	const cardRows = (phases: TodoPhase[], summary = "1/1 tasks completed") =>
		resultRows(
			{
				content: [{ type: "text", text: summary }],
				details: { phases, storage: "session" },
				isError: false,
			} as unknown as ToolCallResult,
			true,
		);
	const one = (name: string, content: string, status: TodoStatus = "pending"): TodoPhase => ({
		name,
		tasks: [{ content, status }],
	});

	it.each<[string, () => string, string[], string[]]>([
		["a task label", () => cardRows([one("Exec", `clear${ESC}screen${BEL}bell`)]), [ESC, BEL], ["clear", "screen"]],
		["a completed label", () => cardRows([one("Exec", `done${ESC}task`, "completed")]), [ESC], ["done"]],
		["a phase header", () => cardRows([one(`Set${ESC}up`, "a"), one("Ship", "b")]), [ESC], ["Set", "up"]],
		["the zero-task fallback", () => cardRows([], `Todo${ESC}not mirrored`), [ESC], ["not mirrored"]],
		["result tabs", () => cardRows([one("Set\tup", "ship\tit", "in_progress"), one("B", "b")]), ["\t"], ["Set"]],
		["fallback tabs", () => cardRows([], "Todo\tnot mirrored"), ["\t"], ["not mirrored"]],
		["stream", () => callRows({ op: "done", task: `ship${ESC}it`, phase: `Ex${BEL}ec` }), [ESC, BEL], ["ship", "Ex"]],
		["stream tabs", () => callRows({ op: "done", task: "ship\tit" }), ["\t"], ["ship", "it"]],
	])("sanitizes %s", (_label, render, forbidden, readable) => {
		const rendered = render();
		for (const bytes of forbidden) expect(rendered).not.toContain(bytes);
		for (const fragment of readable) expect(Bun.stripANSI(rendered)).toContain(fragment);
	});
});

describe("TodoTool acceptance, capability readiness, and fallback decoupling (#21)", () => {
	function createJournalSession(cwd = "/tmp/test") {
		const sessionManager = SessionManager.inMemory(cwd);
		let phases: TodoPhase[] = [];
		const session: ToolSession = {
			cwd,
			hasUI: false,
			getSessionFile: () => null,
			getSessionSpawns: () => "*",
			sessionManager,
			settings: Settings.isolated(),
			getTodoPhases: () => phases,
			setTodoPhases: next => {
				phases = next;
			},
		};
		return { session, sessionManager };
	}

	function recordToolCallAndResult(
		sessionManager: SessionManager,
		callId: string,
		toolName: string,
		args: Record<string, unknown>,
		result: { text?: string; details?: unknown; isError?: boolean; useless?: boolean },
	) {
		sessionManager.appendMessage({
			role: "assistant",
			content: [{ type: "toolCall", id: callId, name: toolName, arguments: args }],
			api: "anthropic-messages",
			provider: "anthropic",
			model: "claude-sonnet-4-5",
			usage: {
				input: 0,
				output: 0,
				cacheRead: 0,
				cacheWrite: 0,
				totalTokens: 0,
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
			},
			stopReason: "toolUse",
			timestamp: Date.now(),
		});
		sessionManager.appendMessage({
			role: "toolResult",
			toolCallId: callId,
			toolName,
			content: [{ type: "text", text: result.text ?? "ok" }],
			details: result.details,
			isError: Boolean(result.isError),
			...(result.useless ? { useless: true } : {}),
			timestamp: Date.now(),
		});
	}

	async function runCommittedTodo(
		tool: TodoTool,
		sessionManager: SessionManager,
		callId: string,
		params: Record<string, unknown>,
	) {
		const res = await tool.execute(callId, params as never);
		sessionManager.appendMessage({
			role: "toolResult",
			toolCallId: callId,
			toolName: "todo",
			content: res.content,
			details: res.details,
			isError: Boolean(res.isError),
			timestamp: Date.now(),
		});
		return res;
	}

	it("replays synthetic Q timeline: 4x triton Not Available before smoke start + findcrypt ok keeps smoke blocked/not 4/4 until real triton call succeeds", async () => {
		const { session, sessionManager } = createJournalSession("/tmp/qianniu");
		const tool = new TodoTool(session);

		await runCommittedTodo(tool, sessionManager, "todo-init", {
			op: "init",
			list: [
				{
					phase: "Verification",
					items: [
						"locate target routine",
						"recover formula",
						"verify offline KAT",
						{
							content: "smoke：triton_analyze status / ghidra_inspect findcrypt 可调用",
							acceptance: [
								{ kind: "tool_callable", tool: "triton_analyze", action: "status" },
								{ kind: "tool_callable", tool: "ghidra_inspect", action: "findcrypt" },
							],
						},
					],
				},
			],
		});

		// Four triton status probes fail with installed:false (isError:false) BEFORE the smoke item starts.
		for (let i = 1; i <= 4; i++) {
			recordToolCallAndResult(
				sessionManager,
				`triton-fail-${i}`,
				"write",
				{ path: "xd://triton_analyze", content: '{"action":"status"}' },
				{
					text: "Triton Environment Status: Not Available\n- Installed: false",
					details: {
						xdev: {
							tool: "triton_analyze",
							mode: "execute",
							args: { action: "status" },
							inner: { action: "status", installed: false, python_path: null },
						},
					},
					isError: false,
				},
			);
		}

		await runCommittedTodo(tool, sessionManager, "todo-d1", { op: "done", task: "locate target routine" });
		await runCommittedTodo(tool, sessionManager, "todo-d2", { op: "done", task: "recover formula" });
		await runCommittedTodo(tool, sessionManager, "todo-d3", { op: "done", task: "verify offline KAT" });

		// ghidra_inspect findcrypt succeeds via xd://
		recordToolCallAndResult(
			sessionManager,
			"findcrypt-ok",
			"write",
			{ path: "xd://ghidra_inspect", content: '{"mode":"findcrypt","path":"sample.bin"}' },
			{
				text: "Found AES S-Box",
				details: {
					xdev: {
						tool: "ghidra_inspect",
						mode: "execute",
						args: { mode: "findcrypt", path: "sample.bin" },
						inner: { status: "ok", mode: "findcrypt", path: "sample.bin" },
					},
				},
				isError: false,
			},
		);

		// Attempting to mark smoke done must fail because triton_analyze status never succeeded.
		const prematureDone = await runCommittedTodo(tool, sessionManager, "todo-smoke-premature", {
			op: "done",
			task: "smoke：triton_analyze status / ghidra_inspect findcrypt 可调用",
		});
		expect(prematureDone.isError).toBe(true);
		const prematureText = prematureDone.content.find(c => c.type === "text")?.text ?? "";
		expect(prematureText).toContain("triton_analyze");
		expect(prematureText).not.toContain("Overall: 4/4 done, 0 open.");

		// Explicit block records honest blocked summary and non-green TUI card.
		const blockedRes = await runCommittedTodo(tool, sessionManager, "todo-smoke-block", {
			op: "block",
			task: "smoke：triton_analyze status / ghidra_inspect findcrypt 可调用",
			reason: "triton_analyze status Not Available (4 probes)",
		});
		expect(blockedRes.isError).toBeUndefined();
		const blockedSummary = blockedRes.content.find(c => c.type === "text")?.text ?? "";
		expect(blockedSummary).toContain("Overall: 3/4 done, 0 open, 1 blocked.");
		expect(blockedSummary).toContain("Remaining items: none (1 blocked).");

		const renderedBlocked = toolText({
			name: "todo",
			args: { op: "block" },
			result: blockedRes,
			expanded: true,
			width: 120,
		});
		expect(renderedBlocked).toContain("blocked: triton_analyze status Not Available");

		// Real triton_analyze status probe now succeeds.
		recordToolCallAndResult(
			sessionManager,
			"triton-ok-5",
			"write",
			{ path: "xd://triton_analyze", content: '{"action":"status"}' },
			{
				text: "Triton Environment Status: Available",
				details: {
					xdev: {
						tool: "triton_analyze",
						mode: "execute",
						args: { action: "status" },
						inner: { action: "status", installed: true, python_path: "/venv/bin/python" },
					},
				},
				isError: false,
			},
		);

		const finalDone = await runCommittedTodo(tool, sessionManager, "todo-smoke-done", {
			op: "done",
			task: "smoke：triton_analyze status / ghidra_inspect findcrypt 可调用",
		});
		expect(finalDone.isError).toBeUndefined();
		const smokeTask = finalDone.details?.phases[0]?.tasks[3];
		expect(smokeTask?.status).toBe("completed");
		expect(smokeTask?.evidence?.map(e => e.toolCallId)).toEqual(["triton-ok-5", "findcrypt-ok"]);
	});

	it("rejects invalid, wrong-target (suffix/case), prior-generation, and superseded call_id evidence", async () => {
		const { session, sessionManager } = createJournalSession("/workspace/proj");
		const tool = new TodoTool(session);

		// Generation 1 call BEFORE replan
		await runCommittedTodo(tool, sessionManager, "init-g1", {
			op: "init",
			items: ["old plan"],
		});
		recordToolCallAndResult(
			sessionManager,
			"gen1-r2-ok",
			"r2_inspect",
			{ mode: "info", path: "/workspace/proj/libtarget.so" },
			{ details: { status: "ok", mode: "info", path: "/workspace/proj/libtarget.so" } },
		);

		// Replan (Generation 2) with exact target requirement
		await runCommittedTodo(tool, sessionManager, "init-g2", {
			op: "init",
			items: [
				{
					content: "inspect exact target",
					acceptance: {
						kind: "tool_callable",
						tool: "r2_inspect",
						action: "info",
						target: "/workspace/proj/libtarget.so",
					},
				},
			],
		});

		// 1. Nonexistent call_id rejected
		const missingId = await tool.execute("d-missing", {
			op: "done",
			task: "inspect exact target",
			call_id: "does-not-exist",
		});
		expect(missingId.isError).toBe(true);

		// 2. Prior-generation call_id rejected
		const staleGen = await tool.execute("d-stale", {
			op: "done",
			task: "inspect exact target",
			call_id: "gen1-r2-ok",
		});
		expect(staleGen.isError).toBe(true);

		// 3. Suffix-spoofed target (/evil/workspace/proj/libtarget.so) and case mismatch rejected
		recordToolCallAndResult(
			sessionManager,
			"wrong-suffix",
			"r2_inspect",
			{ mode: "info", path: "/evil/workspace/proj/libtarget.so" },
			{ details: { status: "ok", mode: "info", path: "/evil/workspace/proj/libtarget.so" } },
		);
		recordToolCallAndResult(
			sessionManager,
			"wrong-case",
			"r2_inspect",
			{ mode: "info", path: "/workspace/proj/LibTarget.so" },
			{ details: { status: "ok", mode: "info", path: "/workspace/proj/LibTarget.so" } },
		);
		expect(
			(await tool.execute("d-suffix", { op: "done", task: "inspect exact target", call_id: "wrong-suffix" }))
				.isError,
		).toBe(true);
		expect(
			(await tool.execute("d-case", { op: "done", task: "inspect exact target", call_id: "wrong-case" })).isError,
		).toBe(true);

		// 4. Valid target call succeeds, then a later call for the same target fails -> cannot cherry-pick old call_id
		recordToolCallAndResult(
			sessionManager,
			"exact-ok",
			"r2_inspect",
			{ mode: "info", path: "./libtarget.so" },
			{ details: { status: "ok", mode: "info", path: "/workspace/proj/libtarget.so" } },
		);
		recordToolCallAndResult(
			sessionManager,
			"exact-later-fail",
			"r2_inspect",
			{ mode: "info", path: "/workspace/proj/libtarget.so" },
			{ details: { status: "missing_dependency", mode: "info", path: "/workspace/proj/libtarget.so" } },
		);
		const superseded = await tool.execute("d-superseded", {
			op: "done",
			task: "inspect exact target",
			call_id: "exact-ok",
		});
		expect(superseded.isError).toBe(true);

		// Recovery call on exact target allows completion
		recordToolCallAndResult(
			sessionManager,
			"exact-recovered",
			"r2_inspect",
			{ mode: "info", path: "/workspace/proj/libtarget.so" },
			{ details: { status: "ok", mode: "info", path: "/workspace/proj/libtarget.so" } },
		);
		const okRes = await tool.execute("d-ok", {
			op: "done",
			task: "inspect exact target",
			call_id: "exact-recovered",
		});
		expect(okRes.isError).toBeUndefined();
		expect(okRes.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("exact-recovered");
	});

	it("keeps original task blocked when a fallback task completes and rejects fallback evidence on original", async () => {
		const { session, sessionManager } = createJournalSession();
		const tool = new TodoTool(session);

		await runCommittedTodo(tool, sessionManager, "init-fb", {
			op: "init",
			phase: "Verify",
			items: [
				{
					content: "symbolic trace via triton",
					acceptance: { kind: "tool_callable", tool: "triton_analyze", action: "replay" },
				},
			],
		});

		// Append fallback task; original task transitions to blocked automatically.
		const appended = await runCommittedTodo(tool, sessionManager, "append-fb", {
			op: "append",
			phase: "Verify",
			fallback_of: "symbolic trace via triton",
			items: ["offline Python KAT verification"],
		});
		expect(appended.isError).toBeUndefined();
		expect(appended.details?.phases[0]?.tasks[0]?.status).toBe("blocked");
		expect(appended.details?.phases[0]?.tasks[1]?.fallbackOf).toBe("symbolic trace via triton");

		recordToolCallAndResult(
			sessionManager,
			"kat-eval-ok",
			"eval",
			{ language: "py", code: "assert 20 == 20" },
			{ details: {}, isError: false },
		);

		const fbDone = await runCommittedTodo(tool, sessionManager, "done-fb", {
			op: "done",
			task: "offline Python KAT verification",
			call_id: "kat-eval-ok",
		});
		expect(fbDone.isError).toBeUndefined();
		const summary = fbDone.content.find(c => c.type === "text")?.text ?? "";
		expect(summary).toContain("Overall: 1/2 done, 0 open, 1 blocked.");
		expect(fbDone.details?.phases[0]?.tasks[0]?.status).toBe("blocked");

		// Attempting to close original task using fallback's call_id must fail.
		const hijack = await tool.execute("done-orig-hijack", {
			op: "done",
			task: "symbolic trace via triton",
			call_id: "kat-eval-ok",
		});
		expect(hijack.isError).toBe(true);
	});

	it("supports deliberate expected_error acceptance, WaitPollGuard neutrality, dropped-not-done counts, and markdown metadata round-trip", async () => {
		const { session, sessionManager } = createJournalSession();
		const tool = new TodoTool(session);

		await runCommittedTodo(tool, sessionManager, "init-neg", {
			op: "init",
			phase: "Checks",
			items: [
				{
					content: "verify invalid flag is rejected",
					acceptance: {
						kind: "tool_callable",
						tool: "bash",
						action: "mycli --bad-flag",
						expectedOutcome: "expected_error",
					},
				},
				{
					content: "run real smoke command",
					acceptance: { kind: "tool_callable", tool: "bash" },
				},
				"optional polish",
			],
		});

		// WaitPollGuard intercepted `bash true` must NOT satisfy `bash` callable requirement.
		recordToolCallAndResult(
			sessionManager,
			"wait-guard-noop",
			"bash",
			{ command: "true" },
			{
				details: {
					unexecuted: true,
					waitPollGuard: { intercepted: true, kind: "noop_bash", reason: "noop", count: 1 },
				},
				isError: false,
				useless: true,
			},
		);
		const noopAttempt = await tool.execute("done-smoke-noop", {
			op: "done",
			task: "run real smoke command",
		});
		expect(noopAttempt.isError).toBe(true);

		// Deliberate negative test fails as expected -> satisfies expected_error.
		recordToolCallAndResult(
			sessionManager,
			"neg-probe-1",
			"bash",
			{ command: "mycli --bad-flag" },
			{ details: { exitCode: 2 }, isError: true },
		);
		const negDone = await runCommittedTodo(tool, sessionManager, "done-neg", {
			op: "done",
			task: "verify invalid flag is rejected",
		});
		expect(negDone.isError).toBeUndefined();
		expect(negDone.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("neg-probe-1");

		// Drop plain optional task -> counted as dropped, NEVER counted as `done`.
		const droppedRes = await runCommittedTodo(tool, sessionManager, "drop-opt", {
			op: "drop",
			task: "optional polish",
		});
		const dropSummary = droppedRes.content.find(c => c.type === "text")?.text ?? "";
		expect(dropSummary).toContain("Overall: 1/3 done, 1 open, 1 dropped.");

		// Markdown export/import round-trip preserves immutable acceptance & evidence.
		const md = phasesToMarkdown(session.getTodoPhases?.() ?? []);
		const { phases: parsed, errors } = markdownToPhases(md);
		expect(errors).toEqual([]);
		expect(parsed[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("neg-probe-1");
		expect(parsed[0]?.tasks[1]?.acceptance).toEqual([{ kind: "tool_callable", tool: "bash" }]);

		// Immutable acceptance task cannot be dropped or removed.
		expect((await tool.execute("try-drop", { op: "drop", task: "run real smoke command" })).isError).toBe(true);
		expect((await tool.execute("try-rm", { op: "rm", task: "run real smoke command" })).isError).toBe(true);
	});
});

describe("TodoTool evidence provenance (#21): docs reads, async settlement, dispatch generation, fallback attribution", () => {
	function createJournalSession(cwd = "/tmp/test") {
		const sessionManager = SessionManager.inMemory(cwd);
		let phases: TodoPhase[] = [];
		const session: ToolSession = {
			cwd,
			hasUI: false,
			getSessionFile: () => null,
			getSessionSpawns: () => "*",
			sessionManager,
			settings: Settings.isolated(),
			getTodoPhases: () => phases,
			setTodoPhases: next => {
				phases = next;
			},
		};
		return { session, sessionManager };
	}

	function appendAssistantCall(
		sessionManager: SessionManager,
		callId: string,
		toolName: string,
		args: Record<string, unknown>,
	) {
		sessionManager.appendMessage({
			role: "assistant",
			content: [{ type: "toolCall", id: callId, name: toolName, arguments: args }],
			api: "anthropic-messages",
			provider: "anthropic",
			model: "claude-sonnet-4-5",
			usage: {
				input: 0,
				output: 0,
				cacheRead: 0,
				cacheWrite: 0,
				totalTokens: 0,
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
			},
			stopReason: "toolUse",
			timestamp: Date.now(),
		});
	}

	function appendToolResult(
		sessionManager: SessionManager,
		callId: string,
		toolName: string,
		result: { text?: string; details?: unknown; isError?: boolean; useless?: boolean },
	) {
		sessionManager.appendMessage({
			role: "toolResult",
			toolCallId: callId,
			toolName,
			content: [{ type: "text", text: result.text ?? "ok" }],
			details: result.details,
			isError: Boolean(result.isError),
			...(result.useless ? { useless: true } : {}),
			timestamp: Date.now(),
		});
	}

	async function runTodo(
		tool: TodoTool,
		sessionManager: SessionManager,
		callId: string,
		params: Record<string, unknown>,
	) {
		const res = await tool.execute(callId, params as never);
		sessionManager.appendMessage({
			role: "toolResult",
			toolCallId: callId,
			toolName: "todo",
			content: res.content,
			details: res.details,
			isError: Boolean(res.isError),
			timestamp: Date.now(),
		});
		return res;
	}

	/** Durable execution record the tracker writes when it attributes an execution to a task. */
	function appendExecutionAttribution(
		sessionManager: SessionManager,
		phases: TodoPhase[],
		execution: Record<string, unknown>,
	) {
		sessionManager.appendCustomEntry(TODO_EXECUTION_SNAPSHOT_CUSTOM_TYPE, { phases, execution });
	}

	it("treats read xd:// documentation as a non-execution and binds background bash only through a settled wait job", async () => {
		const { session, sessionManager } = createJournalSession();
		const tool = new TodoTool(session);
		await runTodo(tool, sessionManager, "init-provenance", {
			op: "init",
			phase: "Checks",
			items: [
				{
					content: "check triton status",
					acceptance: { kind: "tool_callable", tool: "triton_analyze", action: "status" },
				},
				{ content: "background build", acceptance: { kind: "tool_callable", tool: "bash", action: "make build" } },
				{ content: "background test", acceptance: { kind: "tool_callable", tool: "bash", action: "make test" } },
			],
		});

		// `read xd://triton_analyze` returns docs only: it can never satisfy the status requirement.
		appendAssistantCall(sessionManager, "docs-read", "read", { path: "xd://triton_analyze" });
		appendToolResult(sessionManager, "docs-read", "read", { text: "# triton_analyze\nSchema: …" });
		expect(
			(await tool.execute("done-status-docs", { op: "done", task: "check triton status", call_id: "docs-read" }))
				.isError,
		).toBe(true);

		// Background start ack is not verification; the settled `wait` snapshot is.
		appendAssistantCall(sessionManager, "bg-build", "bash", { command: "make build" });
		appendToolResult(sessionManager, "bg-build", "bash", {
			text: "started",
			details: { async: { state: "running", jobId: "job-build", type: "bash" } },
		});
		expect(
			(await tool.execute("done-build-ack", { op: "done", task: "background build", call_id: "bg-build" })).isError,
		).toBe(true);

		appendAssistantCall(sessionManager, "wait-running", "wait", {});
		appendToolResult(sessionManager, "wait-running", "wait", {
			details: { op: "wait", jobs: [{ id: "job-build", type: "bash", status: "running" }] },
		});
		expect((await tool.execute("done-build-running", { op: "done", task: "background build" })).isError).toBe(true);

		appendAssistantCall(sessionManager, "wait-settled", "wait", {});
		appendToolResult(sessionManager, "wait-settled", "wait", {
			details: {
				op: "wait",
				jobs: [{ id: "job-build", type: "bash", status: "completed", exitCode: 0 }],
			},
		});
		const settledDone = await tool.execute("done-build-settled", { op: "done", task: "background build" });
		expect(settledDone.isError).toBeUndefined();
		expect(settledDone.details?.phases[0]?.tasks[1]?.evidence?.[0]?.toolCallId).toBe("bg-build");

		// A completed job with a non-zero exit code is a settled failure, never verification.
		appendAssistantCall(sessionManager, "bg-test", "bash", { command: "make test" });
		appendToolResult(sessionManager, "bg-test", "bash", {
			text: "started",
			details: { async: { state: "running", jobId: "job-test", type: "bash" } },
		});
		appendAssistantCall(sessionManager, "wait-test", "wait", {});
		appendToolResult(sessionManager, "wait-test", "wait", {
			details: { op: "wait", jobs: [{ id: "job-test", type: "bash", status: "completed", exitCode: 2 }] },
		});
		expect((await tool.execute("done-test-failed", { op: "done", task: "background test" })).isError).toBe(true);
	});

	it("keeps a result's dispatch-time plan generation when it is persisted after a later init", async () => {
		const { session, sessionManager } = createJournalSession();
		const tool = new TodoTool(session);

		await runTodo(tool, sessionManager, "init-gen1", { op: "init", items: ["gen1 plan"] });
		// Dispatched under generation 1, but its persisted result lands after the replan below.
		appendAssistantCall(sessionManager, "stale-bash", "bash", { command: "uname -a" });
		await runTodo(tool, sessionManager, "init-gen2", {
			op: "init",
			items: [{ content: "gen2 verify", acceptance: { kind: "tool_callable", tool: "bash", action: "uname -a" } }],
		});
		appendToolResult(sessionManager, "stale-bash", "bash", { details: { output: "Linux", exitCode: 0 } });

		const staleDone = await tool.execute("done-stale", { op: "done", task: "gen2 verify" });
		expect(staleDone.isError).toBe(true);

		appendAssistantCall(sessionManager, "fresh-bash", "bash", { command: "uname -a" });
		appendToolResult(sessionManager, "fresh-bash", "bash", { details: { output: "Linux", exitCode: 0 } });
		const freshDone = await tool.execute("done-fresh", { op: "done", task: "gen2 verify" });
		expect(freshDone.isError).toBeUndefined();
		expect(freshDone.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("fresh-bash");
	});

	it("settles auto-delivered background jobs from the delivery frame's reported exit code", async () => {
		const { session, sessionManager } = createJournalSession();
		const tool = new TodoTool(session);
		await runTodo(tool, sessionManager, "init-async-delivery", {
			op: "init",
			phase: "Build",
			items: [
				{ content: "package build", acceptance: { kind: "tool_callable", tool: "bash", action: "npm run build" } },
				{ content: "test suite", acceptance: { kind: "tool_callable", tool: "bash", action: "npm test" } },
				{ content: "lint pass", acceptance: { kind: "tool_callable", tool: "bash", action: "npm run lint" } },
				{ content: "serve smoke", acceptance: { kind: "tool_callable", tool: "bash", action: "npm run serve" } },
			],
		});

		const startBackground = (callId: string, command: string, jobId: string) => {
			appendAssistantCall(sessionManager, callId, "bash", { command });
			appendToolResult(sessionManager, callId, "bash", {
				text: "started",
				details: { async: { state: "running", jobId, type: "bash" } },
			});
		};

		startBackground("bg-ok-call", "npm run build", "job-ok");
		sessionManager.appendCustomEntry("async-result", {
			jobs: [{ jobId: "job-ok", type: "bash", status: "completed", exitCode: 0 }],
		});
		const okDone = await tool.execute("done-build", { op: "done", task: "package build" });
		expect(okDone.isError).toBeUndefined();
		expect(okDone.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("bg-ok-call");

		startBackground("bg-fail-call", "npm test", "job-fail");
		sessionManager.appendCustomEntry("async-result", {
			jobs: [{ jobId: "job-fail", type: "bash", status: "completed", exitCode: 1 }],
		});
		expect((await tool.execute("done-tests", { op: "done", task: "test suite" })).isError).toBe(true);

		// BashToolDetails reports `exitCode` only when non-zero; a completed bash job already means
		// exit 0, so a frame without a code still settles the originating call as verified.
		startBackground("bg-unknown-call", "npm run lint", "job-unknown");
		sessionManager.appendCustomEntry("async-result", {
			jobs: [{ jobId: "job-unknown", type: "bash", status: "completed" }],
		});
		const lintDone = await tool.execute("done-lint", { op: "done", task: "lint pass" });
		expect(lintDone.isError).toBeUndefined();
		expect(lintDone.details?.phases[0]?.tasks[2]?.evidence?.[0]?.toolCallId).toBe("bg-unknown-call");

		// A delivered failure settles as a failure, never a pass.
		startBackground("bg-killed-call", "npm run serve", "job-killed");
		sessionManager.appendCustomEntry("async-result", {
			jobs: [{ jobId: "job-killed", type: "bash", status: "failed" }],
		});
		expect(
			(await tool.execute("done-serve", { op: "done", task: "serve smoke", call_id: "bg-killed-call" })).isError,
		).toBe(true);
	});

	it("excludes executions attributed to a fallback task from the original task's acceptance and failures", async () => {
		const { session, sessionManager } = createJournalSession();
		const tool = new TodoTool(session);

		const init = await runTodo(tool, sessionManager, "init-original", {
			op: "init",
			phase: "Trace",
			items: [
				{
					content: "triton symbolic trace",
					acceptance: { kind: "tool_callable", tool: "triton_analyze", action: "replay" },
				},
			],
		});
		const gen1 = init.details?.phases[0]?.tasks[0]?.generation ?? 1;

		// Original attempt fails availability while attributed to the original task.
		appendAssistantCall(sessionManager, "triton-original-fail", "triton_analyze", { action: "replay" });
		appendToolResult(sessionManager, "triton-original-fail", "triton_analyze", {
			details: { action: "replay", installed: false },
		});
		appendExecutionAttribution(sessionManager, init.details?.phases ?? [], {
			toolCallId: "triton-original-fail",
			toolName: "triton_analyze",
			effectiveToolName: "triton_analyze",
			action: "replay",
			details: { action: "replay", installed: false },
			isError: false,
			semanticSuccess: false,
			isReadinessFailure: true,
			failureReason: "tool not installed",
			generation: gen1,
			activeTaskContent: "triton symbolic trace",
		});

		const appended = await runTodo(tool, sessionManager, "append-fallback", {
			op: "append",
			phase: "Trace",
			fallback_of: "triton symbolic trace",
			items: ["unidbg symbolic trace"],
		});
		expect(appended.details?.phases[0]?.tasks[0]?.status).toBe("blocked");

		// The fallback succeeds with the SAME tool/action, attributed to the fallback task.
		appendAssistantCall(sessionManager, "triton-fallback-ok", "triton_analyze", { action: "replay" });
		appendToolResult(sessionManager, "triton-fallback-ok", "triton_analyze", {
			details: { action: "replay", installed: true },
		});
		appendExecutionAttribution(sessionManager, appended.details?.phases ?? [], {
			toolCallId: "triton-fallback-ok",
			toolName: "triton_analyze",
			effectiveToolName: "triton_analyze",
			action: "replay",
			details: { action: "replay", installed: true },
			isError: false,
			semanticSuccess: true,
			isReadinessFailure: false,
			generation: appended.details?.phases[0]?.tasks[1]?.generation ?? gen1,
			activeTaskContent: "unidbg symbolic trace",
		});

		const hijack = await tool.execute("done-original-via-fallback", {
			op: "done",
			task: "triton symbolic trace",
			call_id: "triton-fallback-ok",
		});
		expect(hijack.isError).toBe(true);
		expect(String(hijack.content[0]?.type === "text" ? hijack.content[0].text : "")).toContain("fallback");
		expect((await tool.execute("done-original-auto", { op: "done", task: "triton symbolic trace" })).isError).toBe(
			true,
		);

		// Original-attributed success is the only thing that closes the original task.
		appendAssistantCall(sessionManager, "triton-original-ok", "triton_analyze", { action: "replay" });
		appendToolResult(sessionManager, "triton-original-ok", "triton_analyze", {
			details: { action: "replay", installed: true },
		});
		appendExecutionAttribution(sessionManager, appended.details?.phases ?? [], {
			toolCallId: "triton-original-ok",
			toolName: "triton_analyze",
			effectiveToolName: "triton_analyze",
			action: "replay",
			details: { action: "replay", installed: true },
			isError: false,
			semanticSuccess: true,
			isReadinessFailure: false,
			generation: gen1,
			activeTaskContent: "triton symbolic trace",
		});
		const closed = await tool.execute("done-original-ok", { op: "done", task: "triton symbolic trace" });
		expect(closed.isError).toBeUndefined();
		expect(closed.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("triton-original-ok");
	});

	it("updates call generation at tool_execution_start when todo(init) and the first read share one assistant turn", async () => {
		const { session, sessionManager } = createJournalSession("/workspace/proj");
		const tool = new TodoTool(session);

		// Same assistant turn emits todo(init) followed by read(skill://native-binary-reverse).
		sessionManager.appendMessage({
			role: "assistant",
			content: [
				{
					type: "toolCall",
					id: "init-same-turn",
					name: "todo",
					arguments: {
						op: "init",
						items: [
							{
								content: "read skill",
								acceptance: { kind: "tool_callable", tool: "read", target: "skill://native-binary-reverse" },
							},
						],
					},
				},
				{
					type: "toolCall",
					id: "read-same-turn",
					name: "read",
					arguments: { path: "skill://native-binary-reverse" },
				},
			],
			api: "anthropic-messages",
			provider: "anthropic",
			model: "claude-sonnet-4-5",
			usage: {
				input: 0,
				output: 0,
				cacheRead: 0,
				cacheWrite: 0,
				totalTokens: 0,
				cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
			},
			stopReason: "toolUse",
			timestamp: Date.now(),
		});

		// Exclusive todo(init) executes and commits generation 1 before read starts.
		await runTodo(tool, sessionManager, "init-same-turn", {
			op: "init",
			items: [
				{
					content: "read skill",
					acceptance: { kind: "tool_callable", tool: "read", target: "skill://native-binary-reverse" },
				},
			],
		});
		sessionManager.appendCustomEntry("tool_execution_start", {
			toolCallId: "read-same-turn",
			toolName: "read",
			startedAt: new Date().toISOString(),
		});
		sessionManager.appendMessage({
			role: "toolResult",
			toolCallId: "read-same-turn",
			toolName: "read",
			content: [{ type: "text", text: "skill body" }],
			isError: false,
			timestamp: Date.now(),
		});

		const done = await tool.execute("done-same-turn", { op: "done", task: "read skill" });
		expect(done.isError).toBeUndefined();
		expect(done.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("read-same-turn");
	});

	it("matches Claude-prefixed acceptance tool names, skill:// instruction aliases, and pre-assistant tool_execution_start", async () => {
		const { session, sessionManager } = createJournalSession("/workspace/proj");
		const tool = new TodoTool(session);

		await runTodo(tool, sessionManager, "init-prefixed", {
			op: "init",
			items: [
				{
					content: "read skill via _read",
					acceptance: { kind: "tool_callable", tool: "_read", target: "skill://native-binary-reverse/SKILL.md" },
				},
				{
					content: "call mcp via _mcp",
					acceptance: { kind: "tool_callable", tool: "_mcp__unidbg__call" },
				},
			],
		});

		// Simulate async message persistence landing after synchronous tool_execution_start.
		sessionManager.appendCustomEntry("tool_execution_start", {
			toolCallId: "read-prefixed",
			toolName: "read",
			startedAt: new Date().toISOString(),
		});
		appendAssistantCall(sessionManager, "read-prefixed", "read", { path: "skill://native-binary-reverse" });
		appendToolResult(sessionManager, "read-prefixed", "read", { text: "skill body" });

		appendAssistantCall(sessionManager, "mcp-prefixed", "mcp__unidbg__call", {});
		appendToolResult(sessionManager, "mcp-prefixed", "mcp__unidbg__call", { text: "ok" });

		const doneRead = await tool.execute("done-prefixed-read", {
			op: "done",
			task: "read skill via _read",
			call_id: "read-prefixed",
		});
		expect(doneRead.isError).toBeUndefined();
		expect(doneRead.details?.phases[0]?.tasks[0]?.evidence?.[0]?.toolCallId).toBe("read-prefixed");

		const doneMcp = await tool.execute("done-prefixed-mcp", {
			op: "done",
			task: "call mcp via _mcp",
		});
		expect(doneMcp.isError).toBeUndefined();
		expect(doneMcp.details?.phases[0]?.tasks[1]?.evidence?.[0]?.toolCallId).toBe("mcp-prefixed");
	});

	it("clears compound bash toolCommand arg failures on retry and resolves multi-command call_id citations", async () => {
		const { session, sessionManager } = createJournalSession("/workspace/proj");
		const tool = new TodoTool(session);
		const tracker = new TodoTracker({
			agent: { state: { messages: [] } } as never,
			sessionManager,
			settings: session.settings,
			model: () => undefined,
			agentKind: () => "main",
			emitSessionEvent: async () => {},
			scheduleAgentContinue: () => {},
			promptGeneration: () => 0,
			hasWakeSources: () => false,
			getActiveToolNames: () => ["todo", "bash"],
			getEnabledToolNames: () => ["todo", "bash"],
			toolRegistry: () => new Map(),
			planModeEnabled: () => false,
			goalBudgetLimited: () => false,
			prewalkWillHandoff: () => false,
			consumeLastServedToolChoiceLabel: () => undefined,
		});

		const initRes = await runTodo(tool, sessionManager, "init-compound", {
			op: "init",
			items: ["load skills", "inspect binary"],
		});
		tracker.setPhases(initRes.details?.phases ?? []);
		session.setTodoPhases?.(tracker.phases);

		// Compound bash call: help + failing toolCommand (exitCode 2, no parsed args) + help.
		const failArgs = {
			command:
				'binary_metadata_inspect --help; binary_metadata_inspect -j \'{"path":"sample.so"}\'; r2_inspect --help',
		};
		const failDetails = {
			toolCommands: [
				{ tool: "binary_metadata_inspect", mode: "help", exitCode: 0 },
				{ tool: "binary_metadata_inspect", mode: "execute", exitCode: 2 },
				{ tool: "r2_inspect", mode: "help", exitCode: 0 },
			],
		};
		const failOutcome = evaluateToolSemanticOutcome("bash", failDetails, false, failArgs);
		expect(failOutcome.semanticSuccess).toBe(false);
		expect(failOutcome.effectiveToolName).toBe("binary_metadata_inspect");
		expect(failOutcome.action).toBeUndefined();

		tracker.beforeToolCall("bash-fail-cmd", "bash", failArgs);
		appendAssistantCall(sessionManager, "bash-fail-cmd", "bash", failArgs);
		appendToolResult(sessionManager, "bash-fail-cmd", "bash", { isError: false, details: failDetails });
		tracker.onToolResult("bash", false, {
			toolCallId: "bash-fail-cmd",
			toolName: "bash",
			details: failDetails,
			isError: false,
		});
		session.setTodoPhases?.(tracker.phases);
		expect(tracker.phases[0]?.tasks[0]?.unresolvedFailures?.length).toBe(1);
		expect(tracker.phases[0]?.tasks[0]?.unresolvedFailures?.[0]?.action).toBeUndefined();

		// Retry succeeds with explicit action: "info" and clears the failure on the active task.
		const okArgs = {
			command: 'binary_metadata_inspect --help; binary_metadata_inspect -j \'{"action":"info","path":"sample.so"}\'',
		};
		const okDetails = {
			toolCommands: [
				{ tool: "binary_metadata_inspect", mode: "help", exitCode: 0 },
				{
					tool: "binary_metadata_inspect",
					mode: "execute",
					exitCode: 0,
					args: { action: "info", path: "sample.so" },
					inner: { action: "info", path: "sample.so" },
				},
			],
		};
		tracker.beforeToolCall("bash-ok-cmd", "bash", okArgs);
		appendAssistantCall(sessionManager, "bash-ok-cmd", "bash", okArgs);
		appendToolResult(sessionManager, "bash-ok-cmd", "bash", { isError: false, details: okDetails });
		tracker.onToolResult("bash", false, {
			toolCallId: "bash-ok-cmd",
			toolName: "bash",
			details: okDetails,
			isError: false,
		});
		session.setTodoPhases?.(tracker.phases);
		expect(tracker.phases[0]?.tasks[0]?.unresolvedFailures).toBeUndefined();

		const doneFirst = await runTodo(tool, sessionManager, "done-after-retry", {
			op: "done",
			task: "load skills",
			call_id: "bash-ok-cmd",
		});
		expect(doneFirst.isError).toBeUndefined();
		expect(doneFirst.details?.phases[0]?.tasks[0]?.status).toBe("completed");
		tracker.setPhases(doneFirst.details?.phases ?? []);

		// Multi-command bash call (2 non-help dispatches) resolves via parent call_id.
		const multiArgs = {
			command: 'r2_inspect -j \'{"action":"info","path":"sample.so"}\'; evidence -j \'{"action":"add"}\'',
		};
		const multiDetails = {
			toolCommands: [
				{
					tool: "r2_inspect",
					mode: "execute",
					exitCode: 0,
					args: { action: "info", path: "sample.so" },
					inner: { action: "info", path: "sample.so" },
				},
				{
					tool: "evidence",
					mode: "execute",
					exitCode: 0,
					args: { action: "add" },
					inner: { action: "add" },
				},
			],
		};
		tracker.beforeToolCall("bash-multi-cmd", "bash", multiArgs);
		appendAssistantCall(sessionManager, "bash-multi-cmd", "bash", multiArgs);
		appendToolResult(sessionManager, "bash-multi-cmd", "bash", { isError: false, details: multiDetails });
		tracker.onToolResult("bash", false, {
			toolCallId: "bash-multi-cmd",
			toolName: "bash",
			details: multiDetails,
			isError: false,
		});
		session.setTodoPhases?.(tracker.phases);

		const doneSecond = await runTodo(tool, sessionManager, "done-multi", {
			op: "done",
			task: "inspect binary",
			call_id: "bash-multi-cmd",
		});
		expect(doneSecond.isError).toBeUndefined();
		expect(doneSecond.details?.phases[0]?.tasks[1]?.status).toBe("completed");
	});
});
