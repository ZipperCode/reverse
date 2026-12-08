import { afterEach, expect, test } from "bun:test";
import * as fs from "node:fs/promises";
import { clearClaudePluginRootsCache } from "@reverse/coding-agent/discovery/helpers";
import { getEnabledPlugins } from "@reverse/coding-agent/extensibility/plugins/loader";
import { TempDir } from "@reverse/utils";
import { declarePlugins, installPlugins, lockPlugins, pluginPackage } from "./helpers/Ucodingagen30";

afterEach(clearClaudePluginRootsCache);

test("skips stale lockfile-only directories but keeps declared and symlinked plugins", async () => {
	using dir = TempDir.createSync("@reverse-plugin-stale-");
	const home = dir.join("home");
	const cwd = dir.join("project");
	const root = dir.join("home", ".reverse", "plugins");
	const linked = dir.join("linked-source");
	await fs.mkdir(cwd);
	await installPlugins(root, "declared-plugin", "stale-plugin");
	await pluginPackage(linked, "linked-plugin");
	await fs.symlink(
		linked,
		dir.join("home", ".reverse", "plugins", "node_modules", "linked-plugin"),
		process.platform === "win32" ? "junction" : undefined,
	);
	await declarePlugins(root, "declared-plugin");
	await lockPlugins(root, "declared-plugin", "stale-plugin", "linked-plugin");

	const plugins = await getEnabledPlugins(cwd, { home });
	expect(plugins.map(plugin => plugin.name).sort()).toEqual(["declared-plugin", "linked-plugin"]);
});

test("keeps lockfile-only directory plugins when the project has no manifest", async () => {
	using dir = TempDir.createSync("@reverse-project-plugin-");
	const cwd = dir.join("project");
	const root = dir.join("project", ".reverse", "plugins");
	await installPlugins(root, "project-plugin");
	await lockPlugins(root, "project-plugin");

	const plugins = await getEnabledPlugins(cwd, { home: dir.join("home") });
	expect(plugins.map(plugin => [plugin.name, plugin.scope])).toContainEqual(["project-plugin", "project"]);
});
