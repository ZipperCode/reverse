import * as fsSync from "node:fs";
import * as path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, vi } from "bun:test";
import { Settings } from "@reverse/coding-agent/config/settings";
import { disposeAllVmContexts } from "@reverse/coding-agent/eval/js/context-manager";
import { JsRuntime, type RuntimeHooks } from "@reverse/coding-agent/eval/js/shared/runtime";
import { disposeAllKernelSessions } from "@reverse/coding-agent/eval/py/executor";
import { disposePyToolBridge } from "@reverse/coding-agent/eval/py/tool-bridge";
import type { EvalDisplayOutput } from "@reverse/coding-agent/eval/types";
import { AgentStorage } from "@reverse/coding-agent/session/agent-storage";
import type { ToolSession } from "@reverse/coding-agent/tools";
import { createRoot, resolveChildren, type UiNode } from "@reverse/tui";
import { paintNode, staticEnvironment } from "@reverse/tui/term/paint";
import { stripEscapes } from "@reverse/tui/text/ansi";
import { loadThemeSync } from "@reverse/tui/theme/loader";
import { $which, setAgentDir, TempDir } from "@reverse/utils";
import { beginSettingsTest, restoreSettingsTestState, type SettingsTestState } from "./settings-test-state";

/** Real Python kernels only under PI_PYTHON_INTEGRATION=1, like the other real-kernel suites. */
export const PYTHON_INTEGRATION = Bun.env.PI_PYTHON_INTEGRATION === "1";

/** Runtime hooks recording every text chunk and display output. */
export function collectHooks(callTool: RuntimeHooks["callTool"] = async () => undefined): {
	hooks: RuntimeHooks;
	texts: string[];
	displays: EvalDisplayOutput[];
} {
	const texts: string[] = [];
	const displays: EvalDisplayOutput[] = [];
	const hooks: RuntimeHooks = {
		onText: chunk => void texts.push(chunk),
		onDisplay: output => void displays.push(output),
		callTool,
	};
	return { hooks, texts, displays };
}

/** One JsRuntime shared by the enclosing describe, disposed after it. */
export function sharedJsRuntime(sessionId: string): () => JsRuntime {
	let runtime: JsRuntime | undefined;
	beforeAll(() => {
		runtime = new JsRuntime({ initialCwd: process.cwd(), sessionId });
	});
	afterAll(() => runtime?.dispose());
	return () => runtime!;
}

/**
 * Per-test sandbox for real `EvalTool` runs: isolated settings, a temp agent dir, and teardown of every
 * JS worker, Python kernel and tool bridge. `session()` builds a top-level session rooted in the temp dir.
 */
export function evalToolSandbox(prefix: string): {
	dir: () => string;
	session: (settings?: Record<string, unknown>, extra?: Partial<ToolSession>) => ToolSession;
} {
	let temp: TempDir | undefined;
	let settingsState: SettingsTestState;
	beforeEach(() => {
		settingsState = beginSettingsTest();
		temp = TempDir.createSync(`@${prefix}-`);
		setAgentDir(temp.join("agent"));
	});
	afterEach(async () => {
		vi.restoreAllMocks();
		await disposeAllVmContexts();
		await disposeAllKernelSessions();
		await disposePyToolBridge();
		restoreSettingsTestState(settingsState);
		// The tools opened `<agentDir>/agent.db`; Windows cannot delete an open database.
		AgentStorage.close();
		temp?.removeSync();
	});
	const dir = () => temp!.path();
	return {
		dir,
		session(settings = {}, extra = {}) {
			const id = `${prefix}-${crypto.randomUUID()}`;
			return {
				cwd: dir(),
				hasUI: false,
				skills: [],
				settings: Settings.isolated({
					"eval.autoProvision": false,
					"python.interpreter": (() => {
						const envPy = Bun.env.PYTHON?.trim();
						if (envPy) {
							const direct = $which(envPy);
							if (direct) return direct;
							try {
								if (fsSync.statSync(envPy).isFile()) return envPy;
								if (fsSync.statSync(envPy).isDirectory()) {
									const candidate = path.join(envPy, process.platform === "win32" ? "python.exe" : "python");
									if (fsSync.statSync(candidate).isFile()) return candidate;
								}
							} catch {}
						}
						return $which("python3") ?? $which("python") ?? "";
					})(),
					...settings,
				}),
				getSessionFile: () => null,
				getSessionSpawns: () => "*",
				getArtifactsDir: () => null,
				getSessionId: () => id,
				getEvalSessionId: () => id,
				...extra,
			};
		},
	};
}

/**
 * Mounts `view` (a thunk returning JSX) in a reactive root under the dark theme — ASCII symbols when asked —
 * and runs `check` with a painter of its rows (escapes stripped); the root is disposed afterwards.
 */
export function withPainted<T>(
	view: () => unknown,
	check: (paint: (width: number) => string[], node: UiNode) => T,
	options: { ascii?: boolean } = {},
): T {
	return createRoot(dispose => {
		try {
			const [node] = resolveChildren(view())();
			if (!node) throw new Error("view rendered no node");
			const env = staticEnvironment(loadThemeSync("dark", options.ascii ? { symbolPreset: "ascii" } : undefined));
			return check(width => paintNode(env, node, width).rows.map(stripEscapes), node);
		} finally {
			dispose();
		}
	});
}
