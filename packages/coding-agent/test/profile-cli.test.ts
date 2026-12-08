import { afterEach, beforeEach, describe, expect, it, vi } from "bun:test";
import * as os from "node:os";
import * as path from "node:path";
import * as url from "node:url";
import { removeWithRetries, TempDir } from "@reverse/utils";
import {
	__resetProfileSnapshotForTests,
	APP_NAME,
	getActiveProfile,
	getAgentDbPath,
	getAgentDir,
	setAgentDir,
	setProfile,
	VERSION,
} from "@reverse/utils/dirs";
import { Snowflake } from "@reverse/utils/snowflake";
import { runCli } from "../src/cli";
import * as profileAliasCli from "../src/cli/profile-alias";

const repoRoot = path.resolve(import.meta.dir, "..", "..", "..");
const cliEntry = path.join(repoRoot, "packages", "coding-agent", "src", "cli.ts");

async function runProbe(args: string[], marker: string, env: Record<string, string | undefined>, cwd: string) {
	const probe = path.join(cwd, "probe.ts");
	await Bun.write(
		probe,
		[
			`import { runCli } from ${JSON.stringify(url.pathToFileURL(cliEntry).href)};`,
			`await runCli(${JSON.stringify(args)});`,
			`process.stdout.write(${marker});`,
		].join("\n"),
	);
	const home = path.join(cwd, "home");
	const proc = Bun.spawn([process.execPath, probe], {
		cwd: repoRoot,
		stdout: "pipe",
		stderr: "pipe",
		env: {
			...process.env,
			HOME: home,
			USERPROFILE: home,
			REVERSE_CONFIG_DIR: ".test-config",
			REVERSE_NO_TITLE: "1",
			NO_COLOR: "1",
			REVERSE_PROFILE: undefined,
			PI_PROFILE: undefined,
			REVERSE_CODING_AGENT_DIR: undefined,
			REVERSE_PROFILE_BOOTSTRAP_SENTINEL: undefined,
			...env,
		},
	});
	return Promise.all([new Response(proc.stdout).text(), new Response(proc.stderr).text(), proc.exited]);
}

const ENV_KEYS = ["REVERSE_CONFIG_DIR", "REVERSE_PROFILE", "PI_PROFILE", "REVERSE_CODING_AGENT_DIR"] as const;

describe("global --profile flag", () => {
	let configDir = "";
	let originalProfile: string | undefined;
	let originalAgentDir = "";
	let originalEnv: Array<string | undefined>;

	beforeEach(() => {
		originalProfile = getActiveProfile();
		originalAgentDir = getAgentDir();
		originalEnv = ENV_KEYS.map(key => process.env[key]);
		configDir = `.reverse-profile-cli-test-${Snowflake.next()}`;
		process.env.REVERSE_CONFIG_DIR = configDir;
		process.exitCode = 0;
	});

	afterEach(async () => {
		vi.restoreAllMocks();
		setProfile(undefined);
		const oldConfig = originalEnv[0];
		if (oldConfig === undefined) delete process.env.REVERSE_CONFIG_DIR;
		else process.env.REVERSE_CONFIG_DIR = oldConfig;
		if (originalProfile) setProfile(originalProfile);
		else if (originalEnv[3] !== undefined) setAgentDir(originalAgentDir);
		for (const [index, key] of ENV_KEYS.entries()) {
			const value = originalEnv[index];
			if (value === undefined) delete process.env[key];
			else process.env[key] = value;
		}
		__resetProfileSnapshotForTests();
		process.exitCode = 0;
		await removeWithRetries(path.join(os.homedir(), configDir));
	});

	it.each(["flag", "environment"])("activates a profile from the %s before dispatch", async source => {
		const write = vi.spyOn(process.stdout, "write").mockImplementation(() => true);
		const argv = ["--version"];
		if (source === "flag") argv.unshift("--profile=work");
		else {
			setProfile(undefined);
			process.env.REVERSE_PROFILE = "work";
			delete process.env.PI_PROFILE;
		}
		await runCli(argv);
		expect(process.exitCode).toBe(0);
		expect(write.mock.calls.map(([chunk]) => String(chunk)).join("")).toContain(`${APP_NAME}/${VERSION}`);
		expect(getActiveProfile()).toBe("work");
		const agent = path.join(os.homedir(), configDir, "profiles", "work", "agent");
		expect(getAgentDir()).toBe(agent);
		expect(getAgentDbPath()).toBe(path.join(agent, "agent.db"));
	});

	it("installs a shell alias and exits before command dispatch", async () => {
		const installSpy = vi.spyOn(profileAliasCli, "installProfileAlias").mockResolvedValue({
			shell: "bash",
			configPath: "/home/me/.bashrc",
			aliasName: "reverse-work",
			profile: "work",
			command: "reverse --profile=work",
			reloadedWith: ". '/home/me/.bashrc'",
		});
		const outSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);

		await runCli(["--profile", "work", "--alias", "reverse-work", "--version"]);

		expect(process.exitCode).toBe(0);
		expect(installSpy).toHaveBeenCalledWith(
			expect.objectContaining({
				profile: "work",
				aliasName: "reverse-work",
			}),
		);
		const output = outSpy.mock.calls.map(call => String(call[0] ?? "")).join("\n");
		expect(output).toContain("Created reverse-work");
		expect(output).not.toContain(`${APP_NAME}/${VERSION}`);
	});

	it("rejects missing profile values without dispatching", async () => {
		const errSpy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
		const outSpy = vi.spyOn(process.stdout, "write").mockImplementation(() => true);

		await runCli(["--profile", "--version"]);

		expect(process.exitCode).toBe(1);
		expect(errSpy.mock.calls.map(call => String(call[0] ?? "")).join("\n")).toContain(
			"--profile requires a profile name",
		);
		expect(outSpy).not.toHaveBeenCalled();
	});

	it("loads the profile's agent .env before command modules import pi-utils env", async () => {
		using root = TempDir.createSync("@reverse-profile-cli-env-");
		const config = root.join("home", ".test-config");
		await Promise.all([
			Bun.write(path.join(config, "agent", ".env"), "REVERSE_PROFILE_BOOTSTRAP_SENTINEL=default\n"),
			Bun.write(path.join(config, "profiles", "work", "agent", ".env"), "REVERSE_PROFILE_BOOTSTRAP_SENTINEL=work\n"),
		]);
		const [stdout, stderr, exit] = await runProbe(
			["--profile", "work", "config", "list", "--json"],
			'"\\nSENTINEL=" + (Bun.env.REVERSE_PROFILE_BOOTSTRAP_SENTINEL ?? "")',
			{},
			root.path(),
		);
		expect(exit, stderr).toBe(0);
		expect(stdout).toContain("SENTINEL=work");
		expect(stdout).not.toContain("SENTINEL=default");
	}, 30_000);

	it("handles an invalid REVERSE_PROFILE at dispatch instead of crashing the module import", async () => {
		using root = TempDir.createSync("@reverse-profile-cli-env-bad-");
		const [stdout, stderr, exit] = await runProbe(["--version"], '"HANDLED"', { REVERSE_PROFILE: ".." }, root.path());
		expect(stdout, stderr).toContain("HANDLED");
		expect(stderr).toContain("Invalid reverse profile");
		expect(exit).toBe(1);
	}, 30_000);
});
