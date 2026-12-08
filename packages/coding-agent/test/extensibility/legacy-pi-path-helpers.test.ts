import { afterEach, describe, expect, it, spyOn, vi } from "bun:test";
import * as path from "node:path";
import * as configModule from "@reverse/coding-agent/config";
import * as shim from "@reverse/coding-agent/extensibility/legacy-pi-coding-agent-shim";
import * as utils from "@reverse/utils";

// Issue #5968: the legacy package root must expose pi's string-valued `getPackageDir`.
describe("legacy shim getPackageDir", () => {
	afterEach(() => vi.restoreAllMocks());

	it("resolves the coding-agent package root in source mode", () => {
		expect(path.basename(shim.getPackageDir())).toBe("coding-agent");
	});

	// reverse's helper yields undefined inside `bun --compile` (#1423); pi callers path.join() it.
	it.each([
		[true, path.dirname(process.execPath)],
		[false, process.cwd()],
	])("falls back when the canonical helper yields undefined (compiled=%p)", (compiled, expected) => {
		spyOn(configModule, "getPackageDir").mockReturnValue(undefined);
		spyOn(utils, "isCompiledBinary").mockReturnValue(compiled);
		expect(shim.getPackageDir()).toBe(expected);
	});
});
