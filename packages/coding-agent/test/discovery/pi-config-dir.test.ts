import { afterEach, describe, expect, test } from "bun:test";
import * as os from "node:os";
import * as path from "node:path";
import { getConfigDirs } from "@reverse/coding-agent/config";
import { resolveClaudePaths } from "@reverse/coding-agent/config/claude-paths";
import { __resetDirsFromEnvForTests } from "@reverse/utils";
import { restoreEnvValue } from "../helpers/settings-test-state";

const ENV_KEYS = ["REVERSE_CONFIG_DIR", "REVERSE_CODING_AGENT_DIR", "REVERSE_PROFILE", "CLAUDE_CONFIG_DIR"];
const original = new Map(ENV_KEYS.map(key => [key, process.env[key]]));

afterEach(() => {
	for (const [key, value] of original) restoreEnvValue(key, value);
	__resetDirsFromEnvForTests();
});

describe("getConfigDirs user base", () => {
	const agentDir = path.resolve(os.tmpdir(), "reverse-custom-agent-dir");

	test.each<[Record<string, string>, string, string]>([
		[
			{ REVERSE_CONFIG_DIR: ".config/reverse" },
			"commands",
			path.resolve(os.homedir(), ".config/reverse", "agent", "commands"),
		],
		// #18684: `reverse agents unpack` writes to $REVERSE_CODING_AGENT_DIR/agents; discovery must read there too.
		[{ REVERSE_CODING_AGENT_DIR: agentDir }, "agents", path.join(agentDir, "agents")],
	])("env %p puts the %s user dir at %s", (env, subdir, expected) => {
		// Apply directory env the way process startup does: set env, then rebuild the resolver.
		for (const key of ENV_KEYS) restoreEnvValue(key, env[key]);
		__resetDirsFromEnvForTests();
		expect(getConfigDirs(subdir, { project: false })[0]).toEqual({ path: expected, level: "user" });
	});
});

describe("CLAUDE_CONFIG_DIR", () => {
	test("relocates the Claude config dir and .claude.json together", () => {
		process.env.CLAUDE_CONFIG_DIR = "./fixtures/claude-home";
		const root = path.resolve("./fixtures/claude-home");
		expect(resolveClaudePaths("/home/tester")).toEqual({
			configDir: root,
			configFile: path.join(root, ".claude.json"),
		});
	});

	test("keeps the legacy split paths when the override is unset", () => {
		restoreEnvValue("CLAUDE_CONFIG_DIR", undefined);
		expect(resolveClaudePaths("/home/tester")).toEqual({
			configDir: path.join("/home/tester", ".claude"),
			configFile: path.join("/home/tester", ".claude.json"),
		});
	});
});
