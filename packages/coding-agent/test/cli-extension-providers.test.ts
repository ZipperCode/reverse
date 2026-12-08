import { expect, test } from "bun:test";
import { AuthStorage } from "@reverse/ai";
import { parseArgs } from "@reverse/coding-agent/cli/args";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { getModelMatchPreferences, resolveCliModel } from "@reverse/coding-agent/config/model-resolver";
import { resetSettingsForTest, Settings } from "@reverse/coding-agent/config/settings";
import { buildSessionOptions } from "@reverse/coding-agent/main";
import { loadCliExtensionProviders } from "@reverse/coding-agent/sdk";
import { TempDir } from "@reverse/utils";

test("loadCliExtensionProviders makes one-shot CLI selectors resolve registered providers", async () => {
	await using tmp = await TempDir.create("@cli-ext-providers-");
	const extPath = tmp.join("ext.ts");
	await Bun.write(
		extPath,
		`export default function (pi) {
	pi.registerProvider("bench-gw", {
		baseUrl: "https://example.com/v1",
		apiKey: "literal-test-key",
		api: "openai-completions",
		models: [{
			id: "bench-model",
			name: "Bench Model",
			reasoning: false,
			input: ["text"],
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
			contextWindow: 128000,
			maxTokens: 4096,
		}],
	});
}
`,
	);
	const authStorage = await AuthStorage.create(":memory:");
	try {
		const settings = await Settings.init({
			inMemory: true,
			cwd: tmp.path(),
			overrides: { extensions: [extPath], disabledExtensions: [] },
		});
		const modelRegistry = new ModelRegistry(authStorage);
		const preferences = getModelMatchPreferences(settings);
		const resolve = () => resolveCliModel({ cliModel: "bench-gw/bench-model", modelRegistry, preferences });
		expect(resolve().model).toBeUndefined();

		await loadCliExtensionProviders(modelRegistry, settings, tmp.path(), {
			disableExtensionDiscovery: true,
			additionalExtensionPaths: [extPath],
		});

		const result = resolve();
		expect(result.model).toMatchObject({ provider: "bench-gw", id: "bench-model" });
		expect(result.error).toBeUndefined();
	} finally {
		authStorage.close();
		resetSettingsForTest();
	}
});

test("buildSessionOptions defers model resolution when provider and model are set alongside explicit extensions", async () => {
	await using tmp = await TempDir.create("@cli-ext-providers-defer-");
	const extPath = tmp.join("ext.ts");
	await Bun.write(extPath, "export default function () {}\n");
	const authStorage = await AuthStorage.create(tmp.join("auth-defer.db"));
	try {
		const settings = await Settings.init({ inMemory: true, cwd: tmp.path() });
		const modelRegistry = new ModelRegistry(authStorage);
		const parsed = parseArgs([
			"-p",
			"--provider",
			"bench-gw",
			"--model",
			"bench-model",
			"--no-extensions",
			"-e",
			extPath,
		]);
		const options = await buildSessionOptions(parsed, [], undefined, modelRegistry, settings);
		expect(options.modelPattern).toBe("bench-gw/bench-model");
		expect(options.model).toBeUndefined();
	} finally {
		authStorage.close();
	}
});
