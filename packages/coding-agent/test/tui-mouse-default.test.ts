import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "bun:test";
import * as path from "node:path";
import { Agent } from "@reverse/agent";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { resetSettingsForTest, Settings } from "@reverse/coding-agent/config/settings";
import { InteractiveMode } from "@reverse/coding-agent/modes/interactive-mode";
import { cfgComposerShape, cfgTuiMouse, cfgTuiScreen } from "@reverse/coding-agent/modes/settings";
import { AgentSession } from "@reverse/coding-agent/session/agent-session";
import { AuthStorage } from "@reverse/coding-agent/session/auth-storage";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { jsx } from "@reverse/tui";
import { TempDir } from "@reverse/utils";
import { initTheme } from "../src/ui/theme/service";
import { createModeTerminal, type ModeTerminal } from "./helpers/mode-terminal";

const MOUSE_DRAG_ON = "\x1b[?1002h\x1b[?1006h";
const MOUSE_ANY_ON = "\x1b[?1003h\x1b[?1006h";
const MOUSE_TRACKING_OFF = "\x1b[?1006l";

describe("tui.mouse default off runtime behavior", () => {
	let tempDir: TempDir;
	let authStorage: AuthStorage;
	let session: AgentSession;
	let mode: InteractiveMode;
	let term: ModeTerminal;

	beforeAll(() => {
		initTheme();
	});

	beforeEach(async () => {
		resetSettingsForTest();
		tempDir = TempDir.createSync("@pi-tui-mouse-default-");
		await Settings.init({ inMemory: true, cwd: tempDir.path() });
		authStorage = await AuthStorage.create(path.join(tempDir.path(), "testauth.db"));
		const modelRegistry = new ModelRegistry(authStorage);
		const model = modelRegistry.find("anthropic", "claude-sonnet-4-5");
		if (!model) throw new Error("Expected claude-sonnet-4-5 to exist in registry");
		session = new AgentSession({
			agent: new Agent({ initialState: { model, systemPrompt: ["Test"], tools: [], messages: [] } }),
			sessionManager: SessionManager.create(tempDir.path(), tempDir.path()),
			settings: Settings.isolated(),
			modelRegistry,
		});
		term = createModeTerminal({ columns: 120, rows: 32 });
		mode = new InteractiveMode(session, "test", () => {}, undefined, undefined, undefined, term.frame);
	});

	afterEach(async () => {
		vi.restoreAllMocks();
		mode?.stop();
		await mode?.shell.stop();
		term?.dispose();
		await session?.dispose();
		authStorage?.close();
		tempDir?.removeSync();
		resetSettingsForTest();
	});

	async function startFullscreen(): Promise<void> {
		cfgTuiScreen.set(mode.settings, "fullscreen");
		await mode.init({ suppressWelcomeIntro: true });
		void mode.getUserInput();
		await term.settle();
	}

	function appendRows(count: number, prefix = "ROW"): void {
		for (let i = 0; i < count; i++) {
			const label = `${prefix}-${String(i).padStart(3, "0")}`;
			mode.shell.transcript.append(() => jsx("rows", { lines: [label] }));
		}
	}

	it("keeps tui.mouse off by default, enables fullscreen drag mouse capture, and releases on stop", async () => {
		await startFullscreen();

		expect(cfgTuiMouse.get(mode.settings)).toBe(false);
		expect(term.memory.output.some(chunk => chunk.includes(MOUSE_DRAG_ON))).toBe(true);

		// An SGR click with tui.mouse=false is consumed without leaking into the composer draft
		term.feed("\x1b[<0;10;10M");
		term.feed("\x1b[<0;10;10m");
		await term.settle();
		expect(mode.composer.text()).toBe("");

		term.memory.output.length = 0;
		mode.stop();
		await mode.shell.stop();
		expect(term.memory.output.some(chunk => chunk.includes(MOUSE_TRACKING_OFF))).toBe(true);
	});

	it("preserves fullscreen mouse capture across overlays and switches tracking when tui.mouse toggles", async () => {
		await startFullscreen();

		const handle = mode.shell.overlays.show(
			() => jsx("col", { focusable: true, children: jsx("text", { text: "modal overlay" }) }),
			{ focus: root => root, mouse: "any" },
		);
		await term.settle();
		expect(term.memory.output.some(chunk => chunk.includes(MOUSE_ANY_ON))).toBe(true);

		term.memory.output.length = 0;
		handle.close();
		await term.settle();
		expect(term.memory.output.some(chunk => chunk.includes(MOUSE_DRAG_ON))).toBe(true);

		cfgTuiMouse.set(mode.settings, true);
		await term.settle();
		expect(cfgTuiMouse.get(mode.settings)).toBe(true);

		cfgTuiMouse.set(mode.settings, false);
		await term.settle();
		expect(cfgTuiMouse.get(mode.settings)).toBe(false);
	});

	it("scrolls fullscreen transcript with wheel and Alt+PageUp/Down/End while keeping composer and dock fixed", async () => {
		cfgComposerShape.set(mode.settings, "default");
		await startFullscreen();

		appendRows(100);
		mode.composer.setText("line-0\nline-1\nline-2");
		mode.setTodos([
			{
				name: "Scroll tasks",
				tasks: [
					{ content: "DOCK-TODO", status: "in_progress" },
					{ content: "NEXT-TODO", status: "pending" },
				],
			},
		]);
		await term.waitFor(screen => screen.some(row => row.includes("ROW-099")));

		// Wheel up scrolls transcript away from tail while composer draft and todo dock stay visible
		term.mouse({ x: 5, y: 3, button: "wheel-up", action: "press" });
		await term.waitFor(screen => !screen.some(row => row.includes("ROW-099")));
		const afterWheel = term.screen().join("\n");
		expect(afterWheel).toContain("line-2");
		expect(afterWheel).toContain("DOCK-TODO");

		// PageUp scrolls further up; Ctrl+End returns to tail
		term.press("pageup");
		await term.settle();
		const afterPageUp = term.screen().join("\n");
		expect(afterPageUp).not.toContain("ROW-099");
		expect(afterPageUp).toContain("line-2");

		// Ordinary Up/Down stay in the composer without jumping transcript back to tail
		expect(mode.composer.cursor()).toBe("line-0\nline-1\nline-2".length);
		term.press("up");
		await term.settle();
		expect(mode.composer.cursor()).toBeLessThan("line-0\nline-1\nline-2".length);
		expect(term.screen().join("\n")).not.toContain("ROW-099");

		term.press("ctrl+end");
		await term.waitFor(screen => screen.some(row => row.includes("ROW-099")));
		expect(term.screen().join("\n")).toContain("ROW-099");
	});
});
