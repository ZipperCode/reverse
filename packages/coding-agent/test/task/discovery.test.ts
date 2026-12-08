import { afterEach, beforeEach, describe, expect, spyOn, test } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { disableProvider, enableProvider } from "@reverse/coding-agent/capability";
import { clearCache as clearFsCache } from "@reverse/coding-agent/capability/fs";
import { clearAgentPluginRootCache } from "@reverse/coding-agent/discovery/agent-plugin-format";
import { clearClaudePluginRootsCache, injectPluginDirRoots } from "@reverse/coding-agent/discovery/helpers";
import {
	clearReverseExtensionCliRoots,
	injectReverseExtensionCliRoots,
} from "@reverse/coding-agent/discovery/reverse-extension-roots";
import * as agentParser from "@reverse/coding-agent/task/agents";
import { discoverAgents } from "@reverse/coding-agent/task/discovery";
import { createAgentFileCache } from "@reverse/coding-agent/task/discovery-cache";
import { removeWithRetries } from "@reverse/utils";

function markdown(name: string, description: string, body: string, model?: string, tools?: string): string {
	const fields = [`name: ${name}`, `description: ${description}`];
	if (model) fields.push(`model: ${model}`);
	if (tools) fields.push(`tools: ${tools}`);
	return ["---", ...fields, "---", body].join("\n");
}

const REVERSE_AGENT_MD = markdown("reverse-test-agent", "REVERSE-native test agent.", "You are an REVERSE task agent.");
const CLAUDE_AGENT_MD = markdown("cc-test-agent", "Claude Code agent.", "body", "sonnet", "Read, Grep");

async function writeAgent(root: string, name: string, body: string): Promise<void> {
	await Bun.write(path.join(root, "agents", `${name}.md`), body);
}

async function writeReversePluginAgent(home: string): Promise<void> {
	const userPluginsRoot = path.join(home, ".reverse", "plugins");
	const pluginRoot = path.join(userPluginsRoot, "node_modules", "loom");
	await Bun.write(
		path.join(pluginRoot, "package.json"),
		JSON.stringify({ name: "loom", version: "1.0.0", reverse: { version: "1.0.0" } }),
	);
	await Bun.write(
		path.join(userPluginsRoot, "package.json"),
		JSON.stringify({
			name: "reverse-plugins-root",
			version: "0.0.0",
			dependencies: { loom: "1.0.0" },
		}),
	);
	await writeAgent(pluginRoot, "loom-verify-spec", markdown("loom-verify-spec", "Plugin agent.", "Verify the spec."));
}

// Register an omp-installed marketplace plugin via the OMP plugin registry
// (`~/.omp/plugins/installed_plugins.json`), the path listClaudePluginRoots
// reads as origin "omp" — distinct from the node_modules path above. `manifest`
// controls the declared plugin dialect: `.reverse-plugin/plugin.json` (REVERSE-native),
// `.claude-plugin/plugin.json` (Claude Code), `both` (OMP wins by precedence),
// or `none` (bare directory).
async function writeReverseMarketplacePlugin(
	home: string,
	options: {
		agentName: string;
		model: string;
		manifest: "reverse" | "claude" | "both" | "none";
		tools?: string;
	},
): Promise<void> {
	const pluginRoot = path.join(home, "marketplace-cache", options.agentName);
	const { agentName, manifest, model, tools } = options;
	await writeAgent(pluginRoot, agentName, markdown(agentName, "Plugin probe.", "body", model, tools));
	for (const dialect of ["reverse", "claude"]) {
		if (manifest === dialect || manifest === "both") {
			await Bun.write(
				path.join(pluginRoot, `.${dialect}-plugin`, "plugin.json"),
				JSON.stringify({ name: agentName }),
			);
		}
	}

	const registryDir = path.join(home, ".reverse", "plugins");
	await Bun.write(
		path.join(registryDir, "installed_plugins.json"),
		JSON.stringify({
			version: 1,
			plugins: {
				[`${options.agentName}@my-marketplace`]: [
					{ installPath: pluginRoot, version: "1.0.0", scope: "user", enabled: true },
				],
			},
		}),
	);
}

describe("discoverAgents", () => {
	let tempHome: string;
	let projectDir: string;

	beforeEach(async () => {
		tempHome = await fs.mkdtemp(path.join(os.tmpdir(), "omp-task-agent-discovery-"));
		projectDir = path.join(tempHome, "project");
		await fs.mkdir(projectDir, { recursive: true });
	});

	afterEach(async () => {
		enableProvider("reverse-plugins");
		clearReverseExtensionCliRoots();
		await injectPluginDirRoots(tempHome, []);
		clearClaudePluginRootsCache();
		clearAgentPluginRootCache();
		clearFsCache();
		await removeWithRetries(tempHome);
	});

	test("loads OMP agents but skips Claude Code custom agents", async () => {
		await fs.mkdir(path.join(projectDir, ".reverse", "agents"), { recursive: true });
		await Bun.write(path.join(projectDir, ".reverse", "agents", "reverse-test-agent.md"), REVERSE_AGENT_MD);

		await fs.mkdir(path.join(tempHome, ".claude", "agents"), { recursive: true });
		await Bun.write(path.join(tempHome, ".claude", "agents", "user-cc-test-agent.md"), CLAUDE_AGENT_MD);
		await fs.mkdir(path.join(projectDir, ".claude", "agents"), { recursive: true });
		await Bun.write(path.join(projectDir, ".claude", "agents", "project-cc-test-agent.md"), CLAUDE_AGENT_MD);

		const { agents, projectAgentsDir } = await discoverAgents(projectDir, tempHome);
		const names = agents.map(agent => agent.name);

		expect(names).toContain("reverse-test-agent");
		expect(names).not.toContain("cc-test-agent");
		expect(projectAgentsDir).toBe(path.join(projectDir, ".reverse", "agents"));
	});

	test("reuses a persisted parse, but reparses a same-size edit with a restored mtime", async () => {
		const file = path.join(projectDir, "probe.md");
		const snapshot = path.join(tempHome, "cache", "agents.bin");
		const mtime = new Date("2024-01-01T00:00:00Z");
		await Bun.write(file, REVERSE_AGENT_MD);
		await fs.utimes(file, mtime, mtime);

		const cold = createAgentFileCache(snapshot);
		const original = await cold.load(file, "project");
		await cold.save();

		const parse = spyOn(agentParser, "parseAgent");
		try {
			const warm = createAgentFileCache(snapshot);
			expect(await warm.load(file, "project")).toEqual(original);
			expect(parse).not.toHaveBeenCalled();

			await Bun.write(file, REVERSE_AGENT_MD.replace("You are", "You use"));
			await fs.utimes(file, mtime, mtime);
			const edited = createAgentFileCache(snapshot);
			expect((await edited.load(file, "project"))?.systemPrompt).toBe("You use an REVERSE task agent.");
			expect(parse).toHaveBeenCalledTimes(1);

			await Bun.write(snapshot, "not a cache");
			const corrupt = createAgentFileCache(snapshot);
			expect((await corrupt.load(file, "project"))?.systemPrompt).toBe("You use an REVERSE task agent.");
			expect(parse).toHaveBeenCalledTimes(2);
		} finally {
			parse.mockRestore();
		}
	});

	test("rescans additions and removals and promotes the next definition of the same name", async () => {
		const dir = path.join(projectDir, ".reverse", "agents");
		const first = path.join(dir, "01-primary.md");
		await fs.mkdir(dir, { recursive: true });
		await Bun.write(first, REVERSE_AGENT_MD);
		await Bun.write(path.join(dir, "02-fallback.md"), REVERSE_AGENT_MD.replace("You are", "You were"));

		const before = await discoverAgents(projectDir, tempHome);
		expect(before.agents.find(agent => agent.name === "reverse-test-agent")?.filePath).toBe(first);

		await fs.unlink(first);
		await Bun.write(path.join(dir, "03-new.md"), REVERSE_AGENT_MD.replace("reverse-test-agent", "reverse-new-agent"));
		const after = await discoverAgents(projectDir, tempHome);
		expect(after.agents.find(agent => agent.name === "reverse-test-agent")?.systemPrompt).toBe(
			"You were an REVERSE task agent.",
		);
		expect(after.agents.some(agent => agent.name === "reverse-new-agent")).toBe(true);
	});

	test.each([true, false])("discovers npm plugin agents only when reverse-plugins=%s", async enabled => {
		await writeReversePluginAgent(tempHome);
		if (!enabled) disableProvider("reverse-plugins");
		const { agents } = await discoverAgents(projectDir, tempHome);
		expect(agents.some(agent => agent.name === "loom-verify-spec")).toBe(enabled);
	});

	test("CLI extension agents win over project `extensions:` settings on dedup", async () => {
		// listOmpExtensionRoots returns roots in source-precedence order
		// (CLI > project settings > user settings > installed plugins). Agents
		// must honor that order so the `task` surface dedups identically to
		// the skills/hooks/tools surface in discovery/reverse-plugins.ts.
		const cliExt = path.join(tempHome, "cli-ext");
		const projectExt = path.join(tempHome, "project-ext");
		await writeAgent(cliExt, "collide", markdown("collide", "from-cli", "cli body"));
		await writeAgent(projectExt, "collide", markdown("collide", "from-project-settings", "project body"));
		await Bun.write(path.join(projectDir, ".reverse", "settings.json"), JSON.stringify({ extensions: [projectExt] }));
		injectReverseExtensionCliRoots([cliExt], tempHome, projectDir);

		const { agents } = await discoverAgents(projectDir, tempHome);
		const collide = agents.find(agent => agent.name === "collide");

		expect(collide?.description).toBe("from-cli");
		expect(collide?.filePath).toBe(path.join(cliExt, "agents", "collide.md"));
	});

	test("explicit-only CLI roots expose only explicitly named package agents", async () => {
		const staleExt = path.join(tempHome, "stale-ext");
		const explicitExt = path.join(tempHome, "explicit-ext");
		const settingsExt = path.join(tempHome, "settings-ext");
		for (const [root, name] of [
			[staleExt, "stale-agent"],
			[explicitExt, "explicit-agent"],
			[settingsExt, "settings-agent"],
		] as const) {
			await writeAgent(root, name, markdown(name, name, "body"));
		}
		await Bun.write(
			path.join(projectDir, ".reverse", "settings.json"),
			JSON.stringify({ extensions: [settingsExt] }),
		);
		await writeReversePluginAgent(tempHome);

		injectReverseExtensionCliRoots([staleExt], tempHome, projectDir);
		injectReverseExtensionCliRoots([explicitExt], tempHome, projectDir, {
			mode: "explicit-only",
			replace: true,
		});

		const { agents } = await discoverAgents(projectDir, tempHome);
		const names = agents.map(agent => agent.name);

		expect(names).toContain("explicit-agent");
		for (const name of ["stale-agent", "settings-agent", "loom-verify-spec"]) expect(names).not.toContain(name);
	});

	test("discovers agents from a user-scope --plugin-dir root (#11151)", async () => {
		// `--plugin-dir` roots ride the shared plugin registry as user-scope, origin
		// "plugin-dir" entries; user-scope roots must not be dropped.
		const pluginDir = path.join(tempHome, "my-plugin");
		await writeAgent(pluginDir, "plugin-dir-agent", markdown("plugin-dir-agent", "Explicit plugin agent.", "body"));
		await injectPluginDirRoots(tempHome, [pluginDir], projectDir);

		const { agents } = await discoverAgents(projectDir, tempHome);
		const names = agents.map(agent => agent.name);

		expect(names).toContain("plugin-dir-agent");
	});

	// omp-installed marketplace plugins use their manifest dialect, not the install origin (#12028, #12031).
	const requestedTools = "Read, WebFetch, TodoWrite, AskUserQuestion, MultiEdit, Agent";
	test.each([
		{ manifest: "none", expectedModel: ["@advisor", "@smol"] },
		{ manifest: "both", expectedModel: ["@advisor", "@smol"] },
		{
			manifest: "claude",
			expectedModel: undefined,
			expectedTools: ["read", "todo", "ask", "edit", "task"],
			spawns: "*",
		},
		{
			manifest: "reverse",
			expectedModel: ["@advisor", "@smol"],
			expectedTools: ["read", "WebFetch", "TodoWrite", "AskUserQuestion", "MultiEdit", "Agent"],
		},
	] as const)("applies the marketplace agent dialect for $manifest", async row => {
		enableProvider("claude-plugins");
		await writeReverseMarketplacePlugin(tempHome, {
			agentName: "probe",
			manifest: row.manifest,
			model: row.manifest === "claude" ? "sonnet" : '["@advisor", "@smol"]',
			tools: "expectedTools" in row ? requestedTools : undefined,
		});
		const { agents } = await discoverAgents(projectDir, tempHome);
		const found = agents.find(agent => agent.name === "probe");
		if (!found) throw new Error("Expected marketplace agent");
		expect(found.model).toEqual(row.expectedModel && [...row.expectedModel]);
		if (row.expectedTools) {
			expect(found.tools).toEqual([...row.expectedTools]);
			expect(found.spawns).toBe("spawns" in row ? row.spawns : undefined);
		}
	});
});
