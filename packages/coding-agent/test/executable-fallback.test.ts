import * as fs from "node:fs";
import * as path from "node:path";
import * as utils from "@reverse/utils";
import { afterEach, describe, expect, it, vi } from "bun:test";
import {
	resolveCliEntryCmd,
	resolveExecutablePath,
	resolveRestartCmd,
	resolveWorkerSpawnCmd,
} from "../src/subprocess/worker-client";

describe("executable fallback on unlinked binary", () => {
	const originalExecPathDesc = Object.getOwnPropertyDescriptor(process, "execPath");
	const originalArgv0Desc = Object.getOwnPropertyDescriptor(process, "argv0");

	afterEach(() => {
		vi.restoreAllMocks();
		if (originalExecPathDesc) {
			Object.defineProperty(process, "execPath", originalExecPathDesc);
		}
		if (originalArgv0Desc) {
			Object.defineProperty(process, "argv0", originalArgv0Desc);
		}
	});

	function setProcessProp(prop: "execPath" | "argv0", value: string): void {
		Object.defineProperty(process, prop, {
			value,
			writable: true,
			enumerable: true,
			configurable: true,
		});
	}

	const root = process.platform === "win32" ? "C:" : "";
	const running = `${root}/opt/Cellar/reverse/18.1.8/bin/reverse`;
	const launcher = `${root}/opt/bin/reverse`;
	const fromPath = `${root}/usr/local/bin/reverse`;
	const custom = `${root}/usr/local/bin/my-reverse`;

	function stubLaunch(argv0: string, executable: string[], commands: Record<string, string> = {}, compiled = true) {
		setProcessProp("execPath", running);
		setProcessProp("argv0", argv0);
		vi.spyOn(utils, "isCompiledBinary").mockReturnValue(compiled);
		vi.spyOn(utils, "isExecutable").mockImplementation(file => executable.includes(file));
		return vi.spyOn(utils, "$which").mockImplementation(name => commands[name] ?? null);
	}

	it.each<[string, string, string[], Record<string, string>, string]>([
		["healthy binary", "reverse", [running], {}, running],
		["absolute launcher", launcher, [launcher, fromPath], { reverse: fromPath }, launcher],
		["non-executable launcher", launcher, [fromPath], { reverse: fromPath }, fromPath],
		["generic PATH fallback", "reverse", [fromPath], { reverse: fromPath }, fromPath],
		["custom launch name", "my-reverse", [custom], { "my-reverse": custom }, custom],
		["no fallback candidate", "reverse", [], {}, running],
	])("selects the entry point and worker binary for %s", (_case, argv0, executable, commands, expected) => {
		const which = stubLaunch(argv0, executable, commands);
		expect(resolveCliEntryCmd()).toEqual([expected]);
		expect(resolveWorkerSpawnCmd("__reverse_worker_test")).toEqual({ cmd: [expected, "__reverse_worker_test"] });
		if (executable.includes(running)) expect(which).not.toHaveBeenCalled();
	});

	it("does not resolve a relative argv0 against the current directory", () => {
		stubLaunch("./reverse", [path.resolve("./reverse")]);
		expect(resolveExecutablePath()).toBe(running);
	});

	it("does not look up a Windows drive-relative argv0 as a bare command", () => {
		const which = stubLaunch("C:reverse", []);
		expect(resolveExecutablePath()).toBe(running);
		expect(which.mock.calls.map(([name]) => name)).toEqual(["reverse"]);
	});

	it("does not perform fallback lookup for a noncompiled process", () => {
		const which = stubLaunch("reverse", [], { reverse: fromPath }, false);
		expect(resolveExecutablePath()).toBe(running);
		expect(which).not.toHaveBeenCalled();
	});

	it.skipIf(process.platform !== "linux")(
		"spawns a sameBuild worker from the running build, not the one renamed over the binary",
		() => {
			using dir = utils.TempDir.createSync("@reverse-worker-running-build-");
			const reverse = path.join(dir.path(), "reverse");
			const upgrade = path.join(dir.path(), "reverse.new");
			// A private copy of this runtime stands in for the running compiled reverse.
			fs.copyFileSync(process.execPath, reverse);
			fs.writeFileSync(upgrade, "#!/bin/sh\necho installed build\n", { mode: 0o755 });
			const probe = `import { resolveWorkerSpawnCmd } from ${JSON.stringify(path.join(import.meta.dir, "../src/subprocess/worker-client"))};
const [intact] = resolveWorkerSpawnCmd("__reverse_worker_probe", { sameBuild: true }).cmd;
console.log("intact:" + (intact === process.execPath));
require("node:fs").renameSync(${JSON.stringify(upgrade)}, ${JSON.stringify(reverse)});
const [exe] = resolveWorkerSpawnCmd("__reverse_worker_probe", { sameBuild: true }).cmd;
process.stdout.write(Bun.spawnSync([exe, "-e", "console.log('running build')"]).stdout);`;
			const result = Bun.spawnSync([reverse, "-e", probe], { env: { ...Bun.env, REVERSE_COMPILED: "1" } });
			expect(result.stdout.toString().trim().split("\n")).toEqual(["intact:true", "running build"]);
		},
		30_000,
	);

	it.skipIf(process.platform === "win32")(
		"restarts through the upgraded launcher when the old keg is still installed",
		() => {
			stubLaunch("reverse", [running, launcher], { reverse: launcher });
			expect(resolveRestartCmd()).toEqual([launcher]);
			expect(resolveCliEntryCmd()).toEqual([running]);
			expect(resolveWorkerSpawnCmd("__reverse_worker_test")).toEqual({ cmd: [running, "__reverse_worker_test"] });
		},
	);

	it("restarts a build started by path as itself, not as another reverse on PATH", () => {
		stubLaunch(running, [running, launcher], { reverse: launcher });
		expect(resolveRestartCmd()).toEqual([running]);
	});

	// cmd.exe runs `reverse` from the current directory before PATH and passes argv0 as typed, so on
	// Windows a bare argv0 cannot say which copy is running.
	it.skipIf(process.platform !== "win32")("restarts a bare-named Windows launch as itself", () => {
		stubLaunch("reverse", [running, launcher], { reverse: launcher });
		expect(resolveRestartCmd()).toEqual([running]);
	});
});
