import { afterEach, beforeEach, expect, it, spyOn } from "bun:test";
import * as fsp from "node:fs/promises";
import type { Api } from "@reverse/ai";
import { buildModel } from "@reverse/catalog/build";
import { closeModelCache, writeModelCache } from "@reverse/catalog/model-cache";
import { getBundledModel } from "@reverse/catalog/models";
import { resolveModelCacheProviderId } from "@reverse/catalog/provider-models";
import type { ModelSpec } from "@reverse/catalog/types";
import { COPILOT_API_HEADERS } from "@reverse/catalog/wire/github-copilot";
import { Settings } from "@reverse/coding-agent/config/settings";
import { clearReverseExtensionCliRoots } from "@reverse/coding-agent/discovery/reverse-extension-roots";
import { runRootCommand } from "@reverse/coding-agent/main";
import type { CreateAgentSessionOptions } from "@reverse/coding-agent/sdk";
import { AuthStorage } from "@reverse/coding-agent/session/auth-storage";
import { __resetDirsFromEnvForTests, getModelDbPath, setAgentDir, TempDir } from "@reverse/utils";

import { headlessArgs } from "./helpers/Ucodingagen29";

let root: TempDir;
let savedAgentDir: string | undefined;
beforeEach(async () => {
	savedAgentDir = process.env.REVERSE_CODING_AGENT_DIR;
	root = await TempDir.create("@reverse-14075-agent-dir-");
	const agentDir = root.join("agent");
	await fsp.mkdir(agentDir);
	setAgentDir(agentDir);
});

afterEach(async () => {
	clearReverseExtensionCliRoots();
	if (savedAgentDir === undefined) delete process.env.REVERSE_CODING_AGENT_DIR;
	else process.env.REVERSE_CODING_AGENT_DIR = savedAgentDir;
	__resetDirsFromEnvForTests();
	closeModelCache();
	await root.remove();
});

it("--model resolves a cached-only Copilot model exactly instead of its bundled sibling (#14075)", async () => {
	const apiKey = "ghu_test_token";
	const sibling = getBundledModel("github-copilot", "claude-fable-5");
	if (!sibling) throw new Error("Expected bundled Copilot claude-fable-5");
	const servedId = "claude-fable-5.5";
	expect(getBundledModel("github-copilot", servedId)).toBeUndefined();
	const served = buildModel({
		...(sibling as ModelSpec<Api>),
		id: servedId,
		name: "Claude Fable 5.5",
		headers: { ...COPILOT_API_HEADERS },
	});
	writeModelCache(
		resolveModelCacheProviderId("github-copilot", { apiKey }),
		Date.now(),
		[served],
		true,
		"",
		getModelDbPath(),
		[sibling],
		{ ...COPILOT_API_HEADERS },
	);

	const authStorage = await AuthStorage.create(":memory:");
	authStorage.keys.setRuntime("github-copilot", apiKey);
	authStorage.keys.setRuntime("openrouter", "unavailable-key");
	const peek = authStorage.keys.peek.bind(authStorage.keys);
	const peekSpy = spyOn(authStorage.keys, "peek").mockImplementation(async (provider, options) => {
		if (provider === "openrouter") throw new Error("Unrelated credential lookup failed");
		return peek(provider, options);
	});
	const rawArgs = ["--model", `github-copilot/${servedId}`, "--print", "hello"];
	const parsed = headlessArgs(rawArgs, root.join("sessions"));

	let observedOptions: CreateAgentSessionOptions | undefined;
	try {
		await runRootCommand(parsed, rawArgs, {
			discoverAuthStorage: async () => authStorage,
			settings: Settings.isolated({ "marketplace.autoUpdate": "off" }),
			createAgentSession: async options => {
				observedOptions = options;
				throw new Error("stop after session options");
			},
		});
	} catch (error) {
		if (!(error instanceof Error) || error.message !== "stop after session options") throw error;
	} finally {
		peekSpy.mockRestore();
		authStorage.close();
	}

	expect(observedOptions?.model && `${observedOptions.model.provider}/${observedOptions.model.id}`).toBe(
		`github-copilot/${servedId}`,
	);
});
