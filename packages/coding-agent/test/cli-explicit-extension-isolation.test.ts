import { afterAll, beforeAll, expect, test } from "bun:test";
import * as fs from "node:fs/promises";
import type { AuthStorage } from "@reverse/ai";
import { parseArgs } from "@reverse/coding-agent/cli/args";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { Settings } from "@reverse/coding-agent/config/settings";
import { buildSessionOptions } from "@reverse/coding-agent/main";
import { loadSessionExtensions } from "@reverse/coding-agent/sdk";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { EventBus } from "@reverse/coding-agent/utils/event-bus";
import { TempDir } from "@reverse/utils";
import { createInMemoryAuthStorage } from "./helpers/agent-session-setup";

let tempDir: TempDir;
let authStorage: AuthStorage;
let modelRegistry: ModelRegistry;

function options(settings: Settings, ...argv: string[]) {
	return buildSessionOptions(parseArgs(argv), [], SessionManager.inMemory(), modelRegistry, settings);
}

beforeAll(async () => {
	tempDir = await TempDir.create("@cli-explicit-extension-isolation-");
	authStorage = createInMemoryAuthStorage();
	modelRegistry = new ModelRegistry(authStorage, tempDir.join("models.yml"));
});

afterAll(async () => {
	authStorage.close();
	await tempDir.remove();
});

test("buildSessionOptions retains explicit extensions and hooks under --no-extensions", async () => {
	const extensionPath = tempDir.join("extension-package");
	const hookPath = tempDir.join("hook.ts");
	const result = await options(
		Settings.isolated(),
		"--no-extensions",
		"--extension",
		extensionPath,
		"--hook",
		hookPath,
	);

	expect(result).toMatchObject({
		disableExtensionDiscovery: true,
		additionalExtensionPaths: [extensionPath, hookPath],
	});
});

test("trusted extension allowlists are canonical and cannot be expanded by retargeting a symlink", async () => {
	const trustedTarget = tempDir.join("trusted-target.ts");
	const replacementDir = tempDir.join("replacement");
	const trustedLink = tempDir.join("trusted.ts");
	await Bun.write(trustedTarget, "export default function () {}");
	await Bun.write(`${replacementDir}/ambient.ts`, "export default function () {}");
	await fs.symlink(trustedTarget, trustedLink);

	const settings = Settings.isolated();
	const resolved = await options(settings, "--trusted-extension", trustedLink);
	const canonical = await fs.realpath(trustedTarget);
	expect(resolved).toMatchObject({ disableExtensionDiscovery: true, additionalExtensionPaths: [canonical] });

	await fs.unlink(trustedLink);
	await fs.symlink(replacementDir, trustedLink);
	const result = await loadSessionExtensions(resolved, tempDir.path(), settings, new EventBus());

	expect(result.errors).toEqual([]);
	expect(result.extensions.map(extension => extension.resolvedPath)).toEqual([canonical]);
});

test("buildSessionOptions rejects trusted extension directories", async () => {
	await expect(options(Settings.isolated(), "--trusted-extension", tempDir.path())).rejects.toThrow(
		/module file, not a directory/,
	);
});
