import { describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import * as url from "node:url";
import { __buildLegacyPiPackageRootOverrides } from "@reverse/coding-agent/extensibility/plugins/legacy-pi-compat";
import { TempDir } from "@reverse/utils";
import { __renderLegacyPiVirtualModule, collectBundledPiEntries } from "../../scripts/legacy-pi-virtual-module";
import type { BundledPiEntry } from "../../scripts/legacy-pi-virtual-module";

const bundledEntries = await collectBundledPiEntries();
const bundledModuleKeys = new Set(bundledEntries.map(entry => entry.key));
const compiledOverrides = __buildLegacyPiPackageRootOverrides(true, bundledModuleKeys);

/** Renders a registry over `source`, imports it, and returns its `observed` export. */
async function runRegistryProbe(entries: BundledPiEntry[], source: string, dir = path.join(import.meta.dir, "../..")) {
	// Bare package imports in the generated registry need the workspace links (package dir by default).
	const registryPath = path.join(dir, `.probe-legacy-pi-${Bun.randomUUIDv7()}.ts`);
	await Bun.write(registryPath, `${__renderLegacyPiVirtualModule(entries)}\n${source}\n`);
	try {
		// Runtime-selected registry filename: static imports cannot exercise its generated module.
		return (await import(url.pathToFileURL(registryPath).href)).observed;
	} finally {
		await fs.rm(registryPath, { force: true });
	}
}

function entriesFor(...keys: string[]): BundledPiEntry[] {
	return keys.map(key => {
		const entry = bundledEntries.find(candidate => candidate.key === key);
		if (!entry) throw new Error(`${key} is missing from the bundled registry`);
		return entry;
	});
}

const loader = (key: string) => `await BUNDLED_PI_MODULE_LOADERS[${JSON.stringify(key)}]()`;

// Issue #3442: compiled-mode override maps covered only package roots, so subpaths such as
// `@earendil-works/pi-ai/oauth` fell through to bunfs. Every exported module key now routes to
// the `reverse-legacy-pi-bundled:` virtual namespace.
describe("legacy pi compat compiled-mode subpath overrides (issue #3442)", () => {
	it("does not evaluate unrelated host modules while loading the registry", async () => {
		using tempDir = TempDir.createSync("@reverse-legacy-pi-loaders-");
		const modules = ["alpha", "beta"].map(key => {
			const file = tempDir.join(`${key}.ts`);
			return { key, file, entry: { key, binding: `bundled_${key}`, importSpecifier: url.pathToFileURL(file).href } };
		});
		for (const { key, file } of modules) await Bun.write(file, `Reflect.set(globalThis, "__${key}Loads", 1);\n`);
		const counts =
			'export const observed = []; const snap = () => observed.push(["alpha", "beta"].map(k => Reflect.get(globalThis, "__" + k + "Loads") ?? 0));';
		const clear = () => modules.forEach(({ key }) => Reflect.deleteProperty(globalThis, `__${key}Loads`));
		clear();
		try {
			const observed = await runRegistryProbe(
				modules.map(module => module.entry),
				`${counts}\nsnap();\n${loader("alpha")};\nsnap();\n${loader("beta")};\nsnap();`,
				tempDir.path(),
			);
			expect(observed).toEqual([
				[0, 0],
				[1, 0],
				[1, 1],
			]);
		} finally {
			clear();
		}
	});

	it.each([
		{
			// External image-link extensions.
			name: "utility root-wildcard subpaths",
			keys: ["@reverse/utils/lru", "@reverse/utils/marked"],
			source: `const { Lexer } = ${loader("@reverse/utils/marked")};
const { LRUCache } = ${loader("@reverse/utils/lru")};
const cache = new LRUCache({ max: 1 });
cache.set("image", "photo.png");
export const observed = [cache.get("image"), Lexer.lex("[photo.png](file:///tmp/photo.png)")[0].tokens.map(t => [t.type, t.text, t.href])];`,
			expected: ["photo.png", [["link", "photo.png", "file:///tmp/photo.png"]]],
		},
		{
			name: "exported .js utility aliases sharing host modules",
			keys: ["@reverse/utils/lru", "@reverse/utils/lru.js", "@reverse/utils/marked", "@reverse/utils/marked.js"],
			source: `export const observed = [
	(${loader("@reverse/utils/marked.js")}).Lexer === (${loader("@reverse/utils/marked")}).Lexer,
	(${loader("@reverse/utils/lru.js")}).LRUCache === (${loader("@reverse/utils/lru")}).LRUCache,
];`,
			expected: [true, true],
		},
		{
			// The legacy shim imports the shared Pi arg translation rather than copying it.
			name: "the shim's shared Pi translation",
			keys: ["@reverse/ai/providers/cursor-pi-args"],
			source: `const mod = ${loader("@reverse/ai/providers/cursor-pi-args")};
export const observed = [mod.piEscapeRegexLiteral("a.b*c"), mod.piJoinPath("src", "*.ts")];`,
			expected: ["a\\.b\\*c", path.join("src", "*.ts")],
		},
		{
			name: "catalog root and provider-model exports",
			keys: ["@reverse/catalog", "@reverse/catalog/provider-models"],
			source: `const catalog = ${loader("@reverse/catalog")};
const providers = ${loader("@reverse/catalog/provider-models")};
const result = await catalog.createModelManager(providers.anthropicModelManagerOptions()).refresh("offline");
export const observed = result.models.some(model => model.id === "claude-fable-5");`,
			expected: true,
		},
		{
			name: "catalog build exports",
			keys: ["@reverse/catalog/build"],
			source: `export const observed = (${loader("@reverse/catalog/build")}).buildModel({
	id: "custom-model", name: "OpenAI: Sample (latest)", api: "openai-completions", provider: "custom",
	baseUrl: "https://api.example.com/v1", reasoning: false, input: ["text"],
	cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 }, contextWindow: 128000, maxTokens: 8192,
}).name;`,
			expected: "Sample",
		},
		{
			// Extension nodes must share the host pi-tui's reactive runtime, theme and painter registries.
			name: "pi-tui's root, JSX runtime and nested modules",
			keys: [
				"@reverse/tui",
				"@reverse/tui/jsx-runtime",
				"@reverse/tui/theme/runtime",
				"@reverse/tui/term/painters/md",
			],
			source: `const ui = ${loader("@reverse/tui")};
const runtime = ${loader("@reverse/tui/jsx-runtime")};
export const observed = [ui.isUiNode(runtime.jsx("text", { text: "x" })), typeof (${loader("@reverse/tui/theme/runtime")}).currentTheme];`,
			expected: [true, "function"],
		},
	])("loads $name through the bundled registry", async ({ keys, source, expected }) => {
		expect(await runRegistryProbe(entriesFor(...keys), source)).toEqual(expected);
	});

	it.each([
		"@reverse/ai/oauth",
		// Wildcard exports expand to concrete on-disk targets (#3442 follow-up).
		"@reverse/ai/oauth/anthropic",
		"@reverse/ai/oauth/openai-codex",
		"@reverse/coding-agent/web/search/providers/xai",
		"@reverse/coding-agent/web/search/providers/tinyfish",
		"@reverse/coding-agent/web/search/providers/firecrawl",
		"@reverse/coding-agent/web/search/providers/duckduckgo",
		"@reverse/coding-agent/registry/agent-registry",
		// `*` matches across `/`; a real extension (`quota-hud.ts`) broke on this nested key.
		"@reverse/coding-agent/slash-commands/helpers/active-oauth-account",
	])("bundles %s behind its virtual specifier", key => {
		expect(bundledModuleKeys.has(key)).toBe(true);
		expect(compiledOverrides[key]).toBe(`reverse-legacy-pi-bundled:${key}`);
	});

	it.each([
		// coding-agent's root catch-all wildcards would pull the binary entry's whole graph.
		"@reverse/coding-agent/cli",
		"@reverse/coding-agent/main",
		"@reverse/coding-agent/cli.js",
		"@reverse/coding-agent/main.js",
		// Worker entries throw without `parentPort` on the main thread (#3508).
		"@reverse/coding-agent/eval/js/worker-entry",
	])("keeps %s out of the bundle", key => {
		expect(bundledModuleKeys.has(key)).toBe(false);
	});

	it("maps every bundled key except shimmed roots and typebox to its virtual specifier", () => {
		// pi-ai/pi-coding-agent roots use the legacy shims; typebox is served via TYPEBOX_SHIM_PATH.
		const shimmed = new Set(["@reverse/ai", "@reverse/coding-agent", "typebox"]);
		const missing = [...bundledModuleKeys].filter(
			key => !shimmed.has(key) && compiledOverrides[key] !== `reverse-legacy-pi-bundled:${key}`,
		);
		expect(missing).toEqual([]);
		expect(compiledOverrides).not.toHaveProperty("typebox");
	});

	it("does not register subpath overrides in dev/install mode", () => {
		const overrides = __buildLegacyPiPackageRootOverrides(false);
		expect(overrides).not.toHaveProperty("@reverse/ai/oauth");
		expect(overrides).not.toHaveProperty("@reverse/coding-agent/tools");
	});

	it("loads autolearn settings through the bundled registry in compiled mode (issue #16454)", async () => {
		// coding-agent's root `./*` catch-all stays out of the registry, so a subpath
		// only that catch-all serves has no loader and an extension importing it fails.
		const key = "@reverse/coding-agent/autolearn/settings";
		const entry = bundledEntries.find(candidate => candidate.key === key);
		if (!entry) throw new Error("Autolearn settings import is missing from the bundled registry");

		const observed = await runRegistryProbe(
			[entry],
			`const { cfgAutolearnEnabled } = await BUNDLED_PI_MODULE_LOADERS[${JSON.stringify(key)}]();
export const observed = cfgAutolearnEnabled.id;`,
		);
		expect(observed).toBe("autolearn.enabled");
		const overrides = __buildLegacyPiPackageRootOverrides(true, bundledModuleKeys);
		expect(overrides[key]).toBe(`reverse-legacy-pi-bundled:${key}`);
	});
});
