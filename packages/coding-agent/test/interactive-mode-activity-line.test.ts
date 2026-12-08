import { afterEach, describe, expect, it } from "bun:test";
import { settings } from "@reverse/coding-agent/config/settings";
import { cfgComposerTokenRate } from "@reverse/coding-agent/modes/settings";
import type { TodoPhase } from "@reverse/coding-agent/tools/details/todo";
import type { UiNode } from "@reverse/tui";
import { staticEnvironment } from "@reverse/tui/term/paint";
import { describeTree } from "@reverse/tui/testing/corpus";
import { currentTheme } from "@reverse/tui/theme/runtime";
import { useModeHarness } from "./helpers/tcodingagen19";

/** A node as the native backend describes it. */
interface Described {
	readonly k: string;
	readonly key?: string;
	readonly p?: Readonly<Record<string, unknown>>;
	readonly c?: readonly Described[];
}

const PLAN: TodoPhase[] = [
	{ name: "Notifications", tasks: [{ content: "Add new-mail alerts", status: "in_progress" }] },
];

const describeNode = (node: UiNode) => describeTree(node, staticEnvironment(currentTheme()), 100) as Described;
const nodes = (root: Described): Described[] => [root, ...(root.c ?? []).flatMap(nodes)];
const role = (n: Described) => n.p?.role as string | undefined;

describe("InteractiveMode native dock activity line", () => {
	const h = useModeHarness({}, "all");

	afterEach(() => {
		h.mode.clearWorking();
		h.mode.setTodos([]);
		h.session.tokenRate.reset();
		cfgComposerTokenRate.clearOverride(settings);
	});

	const dock = (): Described[] => h.mode.shell.surface.dock().map(describeNode).flatMap(nodes);
	/** The activity line (working row + todo), or undefined while it is empty. */
	const activity = () => dock().find(n => role(n) === "omp.hud.activity");
	const keys = (line: Described | undefined) => (line?.c ?? []).map(n => n.key);

	it("holds the todo between turns, puts the working row first while a turn runs, and is absent when idle", () => {
		expect(activity()).toBeUndefined();

		h.mode.setTodos(PLAN);
		expect(keys(activity())).toEqual(["todo"]);
		expect(activity()?.c?.[0]).toMatchObject({ k: "checklist", p: { mode: "hud", role: "omp.hud.todo" } });
		expect(dock().filter(n => role(n) === "omp.hud.pill")).toEqual([]);

		h.mode.setTodos([]);
		h.mode.ensureWorkingRow();
		expect(keys(activity())).toEqual(["status"]);
		expect(role(activity()!.c![0]!)).toBe("omp.hud.status");
		h.mode.setTodos(PLAN);
		expect(keys(activity())).toEqual(["status", "todo"]);
	});

	it("shows tok/s in the composer bar only with the setting on and a reading", async () => {
		const rate = () => nodes(describeNode(h.mode.composer.node)).find(n => role(n) === "omp.composer.rate");
		h.session.tokenRate.seed(1_000, 10_000);
		expect(rate()).toBeUndefined();

		cfgComposerTokenRate.override(settings, true);
		// The setting change reaches the bar on the next tick.
		await Bun.sleep(0);
		expect(rate()?.p).toMatchObject({ value: 100, unit: "tok/s" });

		h.session.tokenRate.reset();
		// The meter is not reactive: the session event after a reset refreshes the status facts.
		h.mode.statusLine.refresh();
		expect(rate()).toBeUndefined();
	});
});
