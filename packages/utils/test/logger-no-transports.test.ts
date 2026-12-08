import { afterAll, beforeAll, expect, it, spyOn } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { logger } from "@reverse/utils";

// Regression: `setTransports({ file: false, console: false })` left the shared singleton with zero transports but not
// silent, so every later emit — in any later test file of the process — `console.error`'d "[winston] Attempt to write
// logs with no transports…". Disabling all transports must be a clean no-op.

let tempDir: string;
let prevAgentDir: string | undefined;

beforeAll(() => {
	tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "pi-logger-no-transports-"));
	prevAgentDir = process.env.REVERSE_CODING_AGENT_DIR;
	process.env.REVERSE_CODING_AGENT_DIR = tempDir;
});

afterAll(() => {
	if (prevAgentDir === undefined) {
		delete process.env.REVERSE_CODING_AGENT_DIR;
	} else {
		process.env.REVERSE_CODING_AGENT_DIR = prevAgentDir;
	}
	// Detach the file transport before deleting tempDir so no live handle points
	// at a removed dir. With the silent fix this is a harmless no-op, not a leak.
	logger.setTransports({ file: false, console: false });
	fs.rmSync(tempDir, { force: true, recursive: true });
});

it("logger does not warn on emit when every transport is disabled", () => {
	// Ensure the singleton exists, then drop all transports at runtime.
	logger.setTransports({ file: tempDir, console: false });
	logger.info("no-transports-warmup");
	logger.setTransports({ file: false, console: false });
	const errorSpy = spyOn(console, "error");
	try {
		logger.warn("OAuth token refresh failed", { provider: "unit-oauth-select", error: "Error: invalid_grant" });
	} finally {
		errorSpy.mockRestore();
	}
	const warnings = errorSpy.mock.calls
		.flat()
		.filter(arg => String(arg).includes("Attempt to write logs with no transports"));
	expect(warnings).toEqual([]);
});
