import { afterEach, beforeEach, describe, expect, it, type Mock, vi } from "bun:test";
import { KeybindingsManager } from "@reverse/coding-agent/config/keybindings/keybindings";
import { resetSettingsForTest, Settings } from "@reverse/coding-agent/config/settings";
import { InteractiveMode } from "@reverse/coding-agent/modes/interactive-mode";
import { beginStartupComposer } from "@reverse/coding-agent/modes/startup-composer";
import {
	applyStartupComposerPreferences,
	type ComposerLease,
	stopPendingStartupComposer,
	takeStartupComposerLease,
} from "@reverse/coding-agent/modes/startup-frame";
import { memoryTerminal } from "@reverse/tui/testing/memory-terminal";
import { isInteractiveHost, setInteractiveHost } from "@reverse/utils";
import type { StartupPreferences } from "../src/modes/interactive/startup-cache";
import type { StatusPrediction } from "../src/modes/interactive/status-prediction";
import { initTheme } from "../src/ui/theme/service";
import { createModeTerminal, type ModeTerminal } from "./helpers/mode-terminal";
import { assistantMsg, createTestSession, userMsg } from "./utilities";

import {
	cfgAutocompleteMaxVisible,
	cfgComposerShape,
	cfgComposerTokenRate,
	cfgStartupQuiet,
	cfgTuiImeSafeCursor,
	cfgTuiResizeScrollback,
	cfgTuiScreen,
	cfgTuiVimMode,
} from "@reverse/coding-agent/modes/settings";

let savedInteractiveHost: boolean;
beforeEach(() => {
	savedInteractiveHost = isInteractiveHost();
});

afterEach(() => {
	setInteractiveHost(savedInteractiveHost);
});

describe("guarded prepaint shutdown", () => {
	it.each([
		{ key: "Ctrl+C", input: "\x03", code: 130 },
		{ key: "Ctrl+D", input: "\x04", code: 0 },
	])("restores the terminal and exits on $key while an extension is loading", async ({ input, code }) => {
		const child = Bun.spawn(
			[
				process.execPath,
				"-e",
				`import * as fs from "node:fs";
				import { withHostGuard, ExtensionExitError } from "@reverse/coding-agent/extensibility/utils";
				import { beginStartupComposer } from "@reverse/coding-agent/modes/startup-composer";
				import { takeStartupComposerLease } from "@reverse/coding-agent/modes/startup-frame";
				import { memoryTerminal } from "@reverse/tui/testing/memory-terminal";
				const term = memoryTerminal({ columns: 80, rows: 24 });
				beginStartupComposer({ driver: term.options, cache: false });
				await takeStartupComposerLease().ready;
				if (!term.options.stdin.isRaw) throw new Error("prepaint did not claim the terminal");
				process.on("exit", () => fs.writeSync(1, JSON.stringify({ raw: term.options.stdin.isRaw })));
				await withHostGuard(async () => {
					try { process.exit(99); } catch (error) { if (!(error instanceof ExtensionExitError)) throw error; }
					term.feed(${JSON.stringify(input)});
				});
				throw new Error("startup interrupt did not exit");`,
			],
			{ stdin: "ignore", stdout: "pipe", stderr: "pipe" },
		);
		const [status, stdout, stderr] = await Promise.all([
			child.exited,
			new Response(child.stdout).text(),
			new Response(child.stderr).text(),
		]);
		expect(status, stderr).toBe(code);
		expect(JSON.parse(stdout)).toEqual({ raw: false });
	});
});

describe("startup prepaint frame", () => {
	let settings: Settings;
	let config: StartupPreferences;
	let term: ModeTerminal;
	let exit: Mock<(code: number) => void>;
	let cleanup: (() => Promise<void>) | undefined;
	let mode: InteractiveMode | undefined;

	beforeEach(async () => {
		resetSettingsForTest();
		initTheme();
		settings = await Settings.init({ inMemory: true });
		config = {
			quiet: cfgStartupQuiet.get(settings),
			composerShape: cfgComposerShape.get(settings),
			resizeScrollback: cfgTuiResizeScrollback.get(settings),
			autocompleteMaxVisible: cfgAutocompleteMaxVisible.get(settings),
			vim: cfgTuiVimMode.get(settings),
			imeSafeCursor: cfgTuiImeSafeCursor.get(settings),
			screen: cfgTuiScreen.get(settings),
		};
	});

	afterEach(async () => {
		stopPendingStartupComposer();
		mode?.stop();
		await mode?.shell.stop();
		mode = undefined;
		await cleanup?.();
		cleanup = undefined;
		vi.restoreAllMocks();
		term?.dispose();
		resetSettingsForTest();
	});

	/** Start the prepaint frame on an in-memory terminal (`columns`×`rows`) and take its lease. */
	async function prepaint(
		options: {
			columns?: number;
			rows?: number;
			version?: string;
			preferences?: Partial<StartupPreferences>;
			status?: StatusPrediction;
			/** Answer the TSP hello: the frame renders natively, as under Tern. */
			tern?: boolean;
		} = {},
	): Promise<ComposerLease> {
		term = createModeTerminal({ columns: options.columns ?? 100, rows: options.rows ?? 32 });
		exit = vi.fn();
		beginStartupComposer({
			driver: options.tern ? { ...term.memory.options, env: { PI_TUI_NATIVE: "1" } } : term.memory.options,
			version: options.version ?? "test",
			cache: false,
			exit,
			preferences: { ...config, ...options.preferences },
			...(options.status ? { status: options.status } : {}),
		});
		const lease = takeStartupComposerLease();
		if (!lease) throw new Error("no prepaint lease");
		if (options.tern) term.feed('\x1b_tsp;r;{"r":"hello","v":1,"term":"tern","kinds":[]}\x1b\\');
		await lease.ready;
		await term.settle();
		return lease;
	}

	async function adopt(lease: ComposerLease, options: Parameters<typeof createTestSession>[0] = {}, version = "test") {
		const fixture = await createTestSession({ inMemory: true, ...options });
		cleanup = fixture.cleanup;
		mode = new InteractiveMode(fixture.session, version, undefined, undefined, undefined, undefined, lease.frame);
		lease.adopt();
		return { ...fixture, mode };
	}

	const screen = (): string => term.screen().join("\n");

	it("holds Enter until adoption and keeps the live draft and terminal while applying final preferences", async () => {
		const lease = await prepaint();
		const startupHost = lease.frame.shell.host;
		term.type("alpha");
		term.press("enter");
		await term.waitFor(() => lease.frame.composer.text() === "alpha");
		await term.settle();
		expect(lease.frame.composer.text()).toBe("alpha");
		term.type(" ");
		term.paste("one\ntwo");
		term.type(" omega");
		term.press("left");
		await term.waitFor(() => lease.frame.composer.text().endsWith(" omega"));
		await term.settle();

		const expectedDraft = lease.frame.composer.expandedText();
		const expectedCursor = lease.frame.composer.cursor();
		initTheme({ symbolPreset: "ascii" });
		cfgComposerShape.set(settings, "box");
		vi.spyOn(KeybindingsManager, "create").mockReturnValue(KeybindingsManager.inMemory({ "app.clear": "ctrl+x" }));
		const { mode } = await adopt(lease, { settingsOverrides: { symbolPreset: "ascii", "tui.motion": "none" } });
		const pasteEnable = "\x1b[?5522h";
		expect(term.memory.output.join("")).not.toContain(pasteEnable);
		expect(mode.composer).toBe(lease.frame.composer);
		await mode.init({ suppressWelcomeIntro: true });

		expect(mode.shell.host).toBe(startupHost);
		expect(term.memory.output.join("").split(pasteEnable)).toHaveLength(2);
		expect(lease.frame.spinnerInterval.peek()).toBe(0);
		expect(lease.frame.reduceMotion.peek()).toBe(true);
		expect(mode.composer.expandedText()).toBe(expectedDraft);
		expect(mode.composer.cursor()).toBe(expectedCursor);
		// The box shape in the ascii preset.
		await term.waitFor(rows => rows.some(row => row.trimStart().startsWith("+")));
		expect(screen()).not.toContain("╭");

		term.press("ctrl+c");
		await term.settle();
		expect(mode.composer.expandedText()).toBe(expectedDraft);
		term.press("ctrl+x");
		await term.waitFor(() => mode!.composer.text() === "");
		term.type("ready");
		await term.waitFor(() => mode!.composer.text() === "ready");

		const submitted = mode.getUserInput();
		term.press("enter");
		expect(await submitted).toEqual(expect.objectContaining({ text: "ready" }));
		expect(mode.composer.text()).toBe("");
	});

	it("keeps submit gated during initialization, then dispatches with steer", async () => {
		const lease = await prepaint();
		const { mode, session } = await adopt(lease);
		const enteredInit = Promise.withResolvers<void>();
		const releaseInit = Promise.withResolvers<void>();
		vi.spyOn(mode, "refreshSlashCommandState").mockImplementation(async () => {
			enteredInit.resolve();
			await releaseInit.promise;
		});
		const prompt = vi.spyOn(session, "prompt").mockResolvedValue(true);

		try {
			const initializing = mode.init({ suppressWelcomeIntro: true });
			await enteredInit.promise;
			term.type("alpha");
			term.press("enter");
			await term.waitFor(() => mode.composer.text() === "alpha");
			await term.settle();
			expect(prompt).not.toHaveBeenCalled();

			releaseInit.resolve();
			await initializing;
			// Init wired the submit pipeline and lifted the gate: an Enter before
			// the input loop's first getUserInput dispatches directly with steer
			// instead of being silently dropped.
			term.press("enter");
			await term.waitFor(() => prompt.mock.calls.length > 0);
			expect(prompt).toHaveBeenCalledWith("alpha", expect.objectContaining({ streamingBehavior: "steer" }));
			expect(mode.composer.text()).toBe("");
		} finally {
			releaseInit.resolve();
		}
	});

	it("accepts input while the initial CLI prompt's first turn is still running", async () => {
		const lease = await prepaint();
		const { mode, session } = await adopt(lease);
		const turn = Promise.withResolvers<boolean>();
		const prompt = vi.spyOn(session, "prompt").mockResolvedValue(true);

		await mode.init({ suppressWelcomeIntro: true });

		// The `reverse "prompt"` launch shape: the CLI message is dispatched after
		// init and its first turn is still in flight when the user types. The
		// input loop has not reached getUserInput yet.
		prompt.mockReturnValueOnce(turn.promise);
		const initialTurn = session.prompt("count to 25", { streamingBehavior: "steer" });

		term.type("also add tests");
		term.press("enter");
		await term.waitFor(() => prompt.mock.calls.length >= 2);
		expect(prompt).toHaveBeenCalledWith("also add tests", expect.objectContaining({ streamingBehavior: "steer" }));
		expect(mode.composer.text()).toBe("");

		turn.resolve(true);
		await initialTurn;
	});

	it("stops an unadopted prepaint frame on dispose, and leaves an adopted one running", async () => {
		const abandoned = await prepaint();
		abandoned.dispose();
		abandoned.dispose();
		await term.waitFor(() => abandoned.frame.shell.host === undefined);
		term.dispose();

		const adopted = await prepaint();
		adopted.adopt();
		adopted.dispose();
		await term.settle();
		expect(adopted.frame.shell.host).toBeDefined();
		await adopted.frame.shell.stop();
	});

	it("bounds a tall startup draft after adoption in a short terminal", async () => {
		const lease = await prepaint({ columns: 80, rows: 8 });
		lease.frame.composer.setText(Array.from({ length: 18 }, (_, index) => `line-${index}`).join("\n"));
		await term.waitFor(() => lease.frame.composer.text().includes("line-17"));
		const draft = lease.frame.composer.expandedText();
		const { mode } = await adopt(lease);

		await mode.init({ suppressWelcomeIntro: true });
		await term.settle();
		expect(mode.composer.expandedText()).toBe(draft);
		expect(draft.split("\n")).toHaveLength(18);
		const visible = term.screen().filter(row => row.includes("line-"));
		expect(visible.length).toBeGreaterThan(0);
		expect(visible.length).toBeLessThanOrEqual(4);
	});

	it("clears a startup draft on Ctrl+C, then exits on the next before the mode takes over", async () => {
		const lease = await prepaint();
		term.type("draft");
		await term.waitFor(() => lease.frame.composer.text() === "draft");
		term.press("ctrl+c");
		await term.waitFor(() => lease.frame.composer.text() === "");
		term.feed("\x1b[99;5:3u"); // Kitty key-up is not a second Ctrl+C.
		await term.settle();
		expect(exit).not.toHaveBeenCalled();
		term.press("ctrl+c");
		await term.waitFor(() => exit.mock.calls.length > 0);
		expect(exit).toHaveBeenCalledWith(130);
	});

	it("forward-deletes a startup draft before interactive keybindings load, exiting once it is empty", async () => {
		const lease = await prepaint();
		term.type("draft");
		term.press("left"); // so Ctrl+D has a character ahead of the cursor
		term.press("ctrl+d");
		await term.waitFor(() => lease.frame.composer.text() === "draf");
		expect(exit).not.toHaveBeenCalled();

		for (let i = 0; i < 4; i++) term.press("backspace");
		await term.waitFor(() => lease.frame.composer.text() === "");
		term.press("ctrl+d");
		await term.waitFor(() => exit.mock.calls.length > 0);
		expect(exit).toHaveBeenCalledWith(0);
	});

	it("keeps the emergency exit live after adoption until interactive handlers replace it", async () => {
		const lease = await prepaint();
		await adopt(lease);
		// InputController.setupKeyHandlers() has not run yet; a stalled startup must
		// still honor Ctrl+D so a raw-mode user can abort.
		term.press("ctrl+d");
		await term.waitFor(() => exit.mock.calls.length > 0);
		expect(exit).toHaveBeenCalledWith(0);
	});

	it("adopted welcome survives handoff with authoritative data", async () => {
		// The prepaint's speculative version; InteractiveMode's is authoritative.
		const lease = await prepaint({ columns: 80, rows: 32, version: "9.9.8", preferences: { quiet: false } });
		await term.waitFor(rows => rows.some(row => row.includes("v9.9.8")));
		const prepaintComposerRow = term.screen().findLastIndex(row => row.trim() !== "");
		lease.frame.welcome.version.set("9.9.8-predicted");
		await term.waitFor(rows => rows.some(row => row.includes("v9.9.8-predicted")));
		expect(term.screen().findLastIndex(row => row.trim() !== "")).toBe(prepaintComposerRow);

		term.type("draft message");
		await term.waitFor(() => lease.frame.composer.text() === "draft message");
		const { mode } = await adopt(lease, {}, "9.9.9");

		term.type(" between");
		await term.waitFor(() => mode.composer.text() === "draft message between");
		await mode.init({ suppressWelcomeIntro: true });
		await term.waitFor(rows => rows.some(row => row.includes("v9.9.9")));
		await term.settle();

		expect(mode.composer.expandedText()).toBe("draft message between");
		const output = screen();
		expect(output).not.toContain("v9.9.8");
		expect((output.match(/v9\.9\.9/g) || []).length).toBe(1);
		expect(term.screen().findLastIndex(row => row.trim() !== "")).toBe(prepaintComposerRow);
	});

	it.each([false, true])("hands the predicted status bar to the live session (Tern=%s)", async tern => {
		if (tern) cfgComposerTokenRate.set(settings, true);
		const lease = await prepaint({
			tern,
			status: {
				settings: { preset: "default" },
				facts: {
					model: { id: "prophet-9", name: "Prophet 9", thinking: true, contextWindow: 200_000 },
					thinkingLevel: "high",
					usingSubscription: false,
					autoCompact: true,
					context: { tokens: 6_000, window: 200_000, percent: 3 },
				},
			},
		});
		if (tern) expect(lease.frame.shell.native()).toBe(true);
		else await term.waitFor(rows => rows.some(row => row.includes("Prophet 9")));
		const { mode } = await adopt(lease);
		await mode.init({ suppressWelcomeIntro: true });
		if (!tern) await term.waitFor(rows => !rows.some(row => row.includes("Prophet 9")));
	});

	it("preferences feed applies quiet mode", async () => {
		// Settings resolve while the prepaint is still the startup owner (before any lease is taken).
		term = createModeTerminal({ columns: 80, rows: 32 });
		beginStartupComposer({
			driver: term.memory.options,
			version: "9.9.9",
			cache: false,
			preferences: { ...config, quiet: false },
		});
		await term.waitFor(rows => rows.some(row => row.includes("v9.9.9")));

		applyStartupComposerPreferences({ ...config, quiet: true, composerShape: "box", theme: {} });
		await term.waitFor(rows => !rows.some(row => row.includes("v9.9.9")));

		term.type("still editable");
		await term.waitFor(rows => rows.some(row => row.includes("still editable")));
	});

	it("starts a fullscreen session on the alternate screen without erasing the shell's scrollback", async () => {
		const lease = await prepaint({ columns: 80, rows: 24, preferences: { screen: "fullscreen" } });
		expect(term.engine.isMainScreen).toBe(false);
		expect(term.memory.output.join("")).not.toContain("\x1b[3J");
		await lease.frame.shell.stop();
		expect(term.engine.isMainScreen).toBe(true);
	});

	it("switches a prepaint started from a stale cached screen mode to the resolved one", async () => {
		term = createModeTerminal({ columns: 80, rows: 24 });
		beginStartupComposer({ driver: term.memory.options, version: "test", cache: false, preferences: config });
		await term.waitFor(rows => rows.length > 0);
		expect(term.engine.isMainScreen).toBe(true);
		applyStartupComposerPreferences({ ...config, screen: "fullscreen", theme: {} });
		await term.waitFor(() => !term.engine.isMainScreen);
	});

	// A second ED3 during replay archives the old welcome into conhost scrollback (#9597).
	it.each([false, true])("clears native history only once on cold launch (resuming=%s)", async resuming => {
		const lease = await prepaint({ rows: 30, version: "18.0.4" });
		const { mode, sessionManager } = await adopt(lease, {}, "18.0.4");
		if (resuming) {
			sessionManager.appendMessage(userMsg("resume marker question"));
			sessionManager.appendMessage(assistantMsg("resume marker answer"));
		}
		await mode.init({ suppressWelcomeIntro: resuming, clearInitialTerminalHistory: true });
		await mode.renderInitialMessages({ preserveExistingChat: true });
		if (resuming) await term.waitFor(() => term.text().includes("resume marker answer"));
		await term.settle();
		expect(term.memory.output.join("").split("\x1b[3J")).toHaveLength(2);
		expect(
			term
				.text()
				.split("\n")
				.filter(line => line.includes("18.0.4")),
		).toHaveLength(1);
	});
});
