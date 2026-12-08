import * as os from "node:os";
import { Settings } from "@reverse/coding-agent/config/settings";
import type { ToolSession } from "@reverse/coding-agent/tools";

/** Minimal headless ToolSession over isolated settings; spread `overrides` for per-test fields. */
export function toolSession(overrides: Partial<ToolSession> = {}): ToolSession {
	return {
		cwd: os.tmpdir(),
		hasUI: false,
		getSessionFile: () => null,
		getSessionSpawns: () => "*",
		settings: Settings.isolated(),
		skipPythonPreflight: true,
		...overrides,
	};
}
