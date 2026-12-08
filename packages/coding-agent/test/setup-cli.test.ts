import { afterEach, beforeEach, describe, expect, it, vi } from "bun:test";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { TempDir } from "@reverse/utils";
import { checkPythonSetup } from "../src/cli/setup-cli";
import { Settings } from "../src/config/settings";
import { restoreEnvValue } from "./helpers/settings-test-state";
const cliEntry = path.join(import.meta.dir, "..", "src", "cli.ts");

// An activated venv/conda env legitimately outranks the project `.venv`
// (docs/environment-variables.md: VIRTUAL_ENV, then CONDA_PREFIX, then
// `<cwd>/.venv`), so probes that assert on the project venv must not see one.
const ACTIVE_PYTHON_ENV_VARS = ["VIRTUAL_ENV", "CONDA_PREFIX", "CONDA_DEFAULT_ENV"] as const;

interface CliProcessResult {
	exitCode: number;
	output: string;
	error: string;
}

async function runSetupPython(cwd: string): Promise<CliProcessResult> {
	return runSetupWithEnv(cwd, {}, "python", "--json");
}

async function runSetup(cwd: string, ...setupArgs: string[]): Promise<CliProcessResult> {
	return runSetupWithEnv(cwd, {}, ...setupArgs);
}

async function runSetupWithEnv(
	cwd: string,
	extraEnv: NodeJS.ProcessEnv,
	...setupArgs: string[]
): Promise<CliProcessResult> {
	const env: NodeJS.ProcessEnv = {
		...process.env,
		NO_COLOR: "1",
		REVERSE_CODING_AGENT_DIR: path.join(cwd, "agent"),
		...extraEnv,
	};
	for (const name of ACTIVE_PYTHON_ENV_VARS) delete env[name];
	const proc = Bun.spawn([process.execPath, cliEntry, "setup", ...setupArgs], {
		cwd,
		stdout: "pipe",
		stderr: "pipe",
		env,
	});
	const [exitCode, output, error] = await Promise.all([
		proc.exited,
		new Response(proc.stdout).text(),
		new Response(proc.stderr).text(),
	]);
	return { exitCode, output, error };
}

/** Writes an executable stub interpreter exiting with `code`. */
async function stubPython(file: string, code: number): Promise<string> {
	await Bun.write(file, `#!/bin/sh\nexit ${code}\n`);
	await fs.chmod(file, 0o755);
	return file;
}

/**
 * Hide any activated Python environment from the in-process probe: both the live env and the cached
 * shell env (`Settings#getShellConfig().env`). Returns the env restore; `afterEach` undoes the spy.
 */
function hideActivePythonEnv(): () => void {
	const previous = new Map<string, string | undefined>(ACTIVE_PYTHON_ENV_VARS.map(name => [name, process.env[name]]));
	for (const name of ACTIVE_PYTHON_ENV_VARS) delete process.env[name];
	vi.spyOn(Settings.prototype, "getShellConfig").mockReturnValue({
		shell: "/bin/sh",
		args: ["-c"],
		env: { PATH: Bun.env.PATH ?? "", HOME: Bun.env.HOME ?? "" },
		prefix: undefined,
	});
	return () => {
		for (const [name, value] of previous) restoreEnvValue(name, value);
	};
}

const posixIt = it.skipIf(process.platform === "win32");

describe("reverse setup", () => {
	let projectDir: TempDir;
	let cwd: string;

	beforeEach(() => {
		projectDir = TempDir.createSync("@reverse-setup-python-");
		cwd = projectDir.path();
	});

	afterEach(async () => {
		vi.restoreAllMocks();
		await projectDir.remove();
	});

	posixIt("python probes the project-configured interpreter instead of the PATH interpreter", async () => {
		const interpreter = await stubPython(path.join(cwd, "configured-python"), 0);
		await Bun.write(path.join(cwd, ".reverse", "config.yml"), `python:\n  interpreter: ${interpreter}\n`);
		const result = await runSetup(cwd, "python", "--json");
		expect(result.error).toBe("");
		expect(result.exitCode).toBe(0);
		expect(JSON.parse(result.output)).toMatchObject({
			available: true,
			pythonPath: interpreter,
			usingManagedEnv: false,
		});
	});

	posixIt("python prefers the project venv over the PATH interpreter", async () => {
		const interpreter = await stubPython(path.join(cwd, ".venv", "bin", "python"), 0);
		const restoreEnv = hideActivePythonEnv();
		try {
			expect(await checkPythonSetup(cwd)).toMatchObject({
				available: true,
				pythonPath: interpreter,
				usingManagedEnv: false,
			});
		} finally {
			restoreEnv();
		}
	});

	posixIt("python does not let the global probe bypass skip setup validation", async () => {
		const interpreter = await stubPython(path.join(cwd, "configured-python"), 23);
		const previousSkipCheck = process.env.PI_PYTHON_SKIP_CHECK;
		process.env.PI_PYTHON_SKIP_CHECK = "1";
		try {
			expect(await checkPythonSetup(cwd, interpreter)).toMatchObject({
				available: false,
				pythonPath: interpreter,
				usingManagedEnv: false,
			});
		} finally {
			restoreEnvValue("PI_PYTHON_SKIP_CHECK", previousSkipCheck);
		}
	});

	// Regression: `setup --check --json` with no COMPONENT printed USAGE to stdout and exited 0,
	// silently passing scripted health checks. It must fail loudly on stderr.
	it.each([["--check"], ["--json"]])("fails on stderr with a non-zero exit for setup %s", async flag => {
		const result = await runSetup(cwd, flag);
		expect(result.exitCode).not.toBe(0);
		expect(result.output).toBe("");
		expect(result.error).toContain("requires a COMPONENT");
	});
});

describe("reverse setup unified 5-panel components", () => {
	let projectDir: TempDir | undefined;

	afterEach(async () => {
		await projectDir?.remove();
		projectDir = undefined;
	});

	it("handles setup providers --json", async () => {
		projectDir = TempDir.createSync("@reverse-setup-providers-");
		const result = await runSetup(projectDir.path(), "providers", "--json");
		expect(result.exitCode).toBe(0);
		const parsed = JSON.parse(result.output);
		expect(parsed.status).toBe("ok");
		expect(Array.isArray(parsed.providers)).toBe(true);
	});

	it("handles setup providers --check", async () => {
		projectDir = TempDir.createSync("@reverse-setup-providers-check-");
		const result = await runSetup(projectDir.path(), "providers", "--check");
		expect(result.exitCode).toBe(0);
		expect(result.output).toContain("Model Providers Setup Status");
	});

	it("handles setup add --json", async () => {
		projectDir = TempDir.createSync("@reverse-setup-add-");
		const result = await runSetup(projectDir.path(), "add", "--json");
		expect(result.exitCode).toBe(0);
		const parsed = JSON.parse(result.output);
		expect(typeof parsed.customProvidersCount).toBe("number");
		expect(Array.isArray(parsed.models)).toBe(true);
	});

	it("handles setup add --check", async () => {
		projectDir = TempDir.createSync("@reverse-setup-add-check-");
		const result = await runSetup(projectDir.path(), "add", "--check");
		expect(result.exitCode).toBe(0);
		expect(result.output).toContain("Custom Providers Setup Status");
	});

	it("fails on unknown component with error", async () => {
		projectDir = TempDir.createSync("@reverse-setup-invalid-");
		const result = await runSetup(projectDir.path(), "nonexistent_component");
		expect(result.exitCode).not.toBe(0);
	});
});
describe("reverse setup persisted locale in child process", () => {
	let projectDir: TempDir | undefined;

	afterEach(async () => {
		await projectDir?.remove();
		projectDir = undefined;
	});

	it("honors persisted language zh-CN without REVERSE_LANG in CLI subcommand", async () => {
		projectDir = TempDir.createSync("@reverse-setup-zh-");
		const cwd = projectDir.path();
		await Bun.write(path.join(cwd, ".reverse", "config.yml"), "language: zh-CN\n");

		const result = await runSetupWithEnv(cwd, { REVERSE_LANG: "" }, "reverse", "--check");
		expect(result.exitCode).toBe(0);
		expect(result.output).toContain("逆向工程工具链");
	}, 45_000);

	it("preserves explicit REVERSE_LANG override over persisted config in CLI subcommand", async () => {
		projectDir = TempDir.createSync("@reverse-setup-override-");
		const cwd = projectDir.path();
		await Bun.write(path.join(cwd, ".reverse", "config.yml"), "language: zh-CN\n");

		const result = await runSetupWithEnv(cwd, { REVERSE_LANG: "en" }, "reverse", "--check");
		expect(result.exitCode).toBe(0);
		expect(result.output).toContain("Reverse engineering toolchain");
	}, 45_000);
});
