import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, describe, expect, it, type Mock, vi } from "bun:test";
import { resetSettingsForTest, Settings } from "@reverse/coding-agent/config/settings";
import { SelectorController } from "@reverse/coding-agent/modes/controllers/selector-controller";
import type { InteractiveModeContext } from "@reverse/coding-agent/modes/types";
import { AgentStorage } from "@reverse/coding-agent/session/agent-storage";
import type { HistoryStorage } from "@reverse/coding-agent/session/history-storage";
import type { SessionInfo } from "@reverse/coding-agent/session/session-listing";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { createRoot, jsx } from "@reverse/tui";
import { removeWithRetries } from "@reverse/utils";
import * as historySearchModule from "../../../src/ui/overlays/pickers/history-search";
import * as sessionSelectorModule from "../../../src/ui/overlays/pickers/session-selector";
import { createModeTerminal } from "../../helpers/mode-terminal";

afterEach(() => vi.restoreAllMocks());

/** An overlay or editor-area handle whose view was built (in a root of its own) and can be closed. */
function fakeHandle(factory: () => unknown): { node: object; closed: boolean; close: Mock<() => void> } {
	createRoot(factory);
	return { node: {}, closed: false, close: vi.fn() };
}

describe("SelectorController.focusActiveEditorArea", () => {
	// #3349: closing a fullscreen overlay over a hook prompt gives the keys to that prompt, not the composer.
	it("hands focus back to the shell's home, the editor area's owner", () => {
		const focus = vi.fn();
		const ctx = { shell: { focus } } as unknown as InteractiveModeContext;

		new SelectorController(ctx).focusActiveEditorArea();
		expect(focus.mock.calls).toEqual([[null]]);
	});
});

describe("SelectorController.showHistorySearch", () => {
	const storage = {
		getRecent: () => [{ id: 1, prompt: "deploy the release", created_at: 0, useCount: 1 }],
		search: () => [],
	} as unknown as HistoryStorage;

	function setup(focusedPrompt: boolean) {
		let picker: historySearchModule.HistorySearchProps | undefined;
		vi.spyOn(historySearchModule, "HistorySearch").mockImplementation(props => {
			picker = props;
			return [];
		});
		const promptNode = {};
		const prompt = { node: promptNode, attachImage: vi.fn(), setText: vi.fn() };
		const composer = { setText: vi.fn() };
		let dialog: { close: Mock<() => void> } | undefined;
		const ctx = {
			historyStorage: storage,
			editorAreaDialogOpen: () => false,
			composer,
			promptPasteTarget: prompt,
			shell: { focused: () => (focusedPrompt ? promptNode : null) },
			showEditorAreaDialog: vi.fn((factory: () => unknown) => (dialog = fakeHandle(factory))),
		} as unknown as InteractiveModeContext;
		new SelectorController(ctx).showHistorySearch();
		if (!picker || !dialog) throw new Error("history search was not mounted in the editor area");
		return { picker, dialog, prompt, composer };
	}

	it.each([
		["the focused prompt, not the hidden composer", true],
		["the composer when no prompt holds its place", false],
	])("delivers the picked entry to %s", (_name, focusedPrompt) => {
		const { picker, dialog, prompt, composer } = setup(focusedPrompt);
		picker.onSelect("deploy the release");
		expect(dialog.close).toHaveBeenCalledTimes(1);
		expect((focusedPrompt ? prompt : composer).setText).toHaveBeenCalledWith("deploy the release");
		expect((focusedPrompt ? composer : prompt).setText).not.toHaveBeenCalled();
	});
});

describe("SelectorController session replacement overlay", () => {
	it("keeps the fullscreen selector visible until the resumed transcript is ready", async () => {
		const session: SessionInfo = {
			path: "/tmp/resume.jsonl",
			id: "resume",
			cwd: "/tmp",
			title: "Resume target",
			created: new Date("2026-01-01T00:00:00Z"),
			modified: new Date("2026-01-02T00:00:00Z"),
			messageCount: 2,
			size: 1,
			firstMessage: "first",
			allMessagesText: "first second",
		};
		const listed = [session];
		vi.spyOn(SessionManager, "listForPicker").mockResolvedValue({
			sessions: listed,
			complete: Promise.resolve(listed),
		});
		let picker: sessionSelectorModule.SessionSelectorProps | undefined;
		vi.spyOn(sessionSelectorModule, "SessionSelector").mockImplementation(props => {
			picker = props;
			return [];
		});
		const overlayClosed = Promise.withResolvers<void>();
		const close = vi.fn(() => overlayClosed.resolve());
		const ctx = {
			settings: Settings.isolated(),
			sessionManager: {
				getCwd: () => "/tmp",
				getSessionDir: () => "/tmp",
				getSessionFile: () => session.path,
			},
			shell: {
				focus: vi.fn(),
				size: () => ({ columns: 80, rows: 24 }),
				overlays: {
					show: vi.fn((factory: () => unknown) => ({ ...fakeHandle(factory), close })),
				},
			},
		} as unknown as InteractiveModeContext;
		const controller = new SelectorController(ctx);
		const resumeStarted = Promise.withResolvers<void>();
		const resumed = Promise.withResolvers<boolean>();
		const handleResume = vi.spyOn(controller, "handleResumeSession").mockImplementation(() => {
			resumeStarted.resolve();
			return resumed.promise;
		});
		await controller.showSessionSelector();
		if (!picker) throw new Error("Expected the session picker");
		picker.onSelect(session);
		await resumeStarted.promise;

		expect(handleResume).toHaveBeenCalledWith(session.path, { followContinuation: true });
		expect(close).not.toHaveBeenCalled();

		// Mounted until resume finishes, but locked against a second selection.
		expect(picker.locked?.()).toBe(true);
		picker.onSelect(session);
		expect(handleResume).toHaveBeenCalledTimes(1);
		expect(close).not.toHaveBeenCalled();

		resumed.resolve(true);
		await overlayClosed.promise;
		expect(close).toHaveBeenCalledTimes(1);
	});
});

describe("SelectorController.showCustomProviderWizard", () => {
	it("mounts custom provider wizard over active overlay, accepts typing/editing/Enter into Step 2, and restores overlay and composer", async () => {
		const term = createModeTerminal({ columns: 100, rows: 32 });
		await term.start();
		try {
			const shell = term.frame.shell;
			const composer = term.frame.composer;
			shell.setHome(composer.field);
			composer.setText("original editor input");
			shell.focus(null);

			// Mount an active background overlay (simulating an active fullscreen setup or modal)
			const backgroundHandle = shell.overlays.show(
				() => jsx("col", { focusable: true, children: jsx("text", { text: "active background overlay" }) }),
				{ focus: root => root },
			);
			const backgroundNode = backgroundHandle.node;
			expect(shell.focused()).toBe(backgroundNode);

			const ctx = {
				shell,
				composer,
				session: {
					modelRegistry: {
						getAll: () => [],
						authStorage: {
							credentials: { has: () => false },
							keys: { source: () => undefined },
						},
						refresh: vi.fn(),
					},
				},
				settings: Settings.isolated(),
				showStatus: vi.fn(),
				showError: vi.fn(),
			} as unknown as InteractiveModeContext;

			const controller = new SelectorController(ctx);
			await term.settle();

			// Invoke real showCustomProviderWizard
			const wizardPromise = controller.showCustomProviderWizard();
			await term.settle();

			// 1. The nested custom provider wizard overlay owns focus over background overlay and composer
			const focused = shell.focused();
			expect(focused).not.toBeNull();
			expect(focused).not.toBe(backgroundNode);
			expect(focused).not.toBe(composer.field);

			// 2. Dispatch real typing: "custom-prov"
			term.type("custom-prov");
			await term.settle();
			expect(term.screen().join("\n")).toContain("custom-prov");

			// 3. Dispatch backspace: delete 'v', then type 'v' and Enter
			term.press("backspace");
			await term.settle();
			expect(term.screen().join("\n")).not.toContain("custom-prov");
			expect(term.screen().join("\n")).toContain("custom-pro");

			term.type("v");
			term.press("enter");
			await term.settle();

			// 4. Explicit Step 2 assertion
			const step2Viewport = term.screen().join("\n");
			expect(step2Viewport).toContain("Step 2: API Protocol");
			expect(step2Viewport).toContain("OpenAI Chat Completions");

			// 5. Cancel wizard via Ctrl+C
			term.press("ctrl+c");
			await wizardPromise;
			await term.settle();

			// 6. Verify wizard overlay closed and background overlay regained focus
			expect(shell.focused()).toBe(backgroundNode);

			// 7. Closing background overlay restores focus and input routing to original composer
			backgroundHandle.close();
			await term.settle();
			expect(shell.focused()).toBe(composer.field);
			expect(composer.text()).toBe("original editor input");

			term.type("!");
			await term.settle();
			expect(composer.text()).toBe("original editor input!");
		} finally {
			await term.frame.shell.stop();
			term.dispose();
		}
	});
});

describe("SelectorController.showProviderModelsWizard", () => {
	it("restores focus to the active home or background overlay when management closes", async () => {
		const dir = fs.mkdtempSync(path.join(os.tmpdir(), "reverse-manager-focus-"));
		const term = createModeTerminal({ columns: 100, rows: 32 });
		await term.start();
		try {
			fs.writeFileSync(
				path.join(dir, "models.yml"),
				"providers:\n  local-focus:\n    api: openai-completions\n    baseUrl: http://127.0.0.1:8080/v1\n    models:\n      - id: local-model\n",
			);
			const shell = term.frame.shell;
			const composer = term.frame.composer;
			shell.setHome(composer.field);
			shell.focus(null);
			const settings = await Settings.loadIsolated({ cwd: dir, agentDir: dir });
			const controller = new SelectorController({
				shell,
				composer,
				settings,
				session: { modelRegistry: {} },
				showError: (message: string) => {
					throw new Error(message);
				},
			} as unknown as InteractiveModeContext);

			const management = controller.showProviderModelsWizard("local-focus");
			await term.settle();
			expect(shell.overlays.open()).toBe(true);
			term.press("escape");
			await management;
			await term.settle();
			expect(shell.focused()).toBe(composer.field);
			term.type("approval");
			await term.settle();
			expect(composer.text()).toBe("approval");

			const backgroundKeys: string[] = [];
			const backgroundHandle = shell.overlays.show(
				() =>
					jsx("col", {
						focusable: true,
						onKey: (key: { text?: string }) => {
							if (key.text) backgroundKeys.push(key.text);
							return true;
						},
						children: jsx("text", { text: "background overlay" }),
					}),
				{ focus: root => root },
			);
			const nested = controller.showProviderModelsWizard("local-focus");
			await term.settle();
			term.press("escape");
			await nested;
			await term.settle();
			expect(shell.focused()).toBe(backgroundHandle.node);
			term.type("setup");
			await term.settle();
			expect(backgroundKeys.join("")).toBe("setup");
			backgroundHandle.close();
		} finally {
			await term.frame.shell.stop();
			term.dispose();
			resetSettingsForTest();
			AgentStorage.close();
			await removeWithRetries(dir);
		}
	});
});
