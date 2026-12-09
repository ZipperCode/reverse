import { describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { type } from "@reverse/reversetype";
import type { AgentTool } from "@reverse/agent";
import type { Model } from "@reverse/ai";
import { Settings } from "@reverse/coding-agent/config/settings";
import { BUILTIN_SKILL_SOURCES } from "@reverse/coding-agent/discovery/builtin-skills";
import { createAgentSession } from "@reverse/coding-agent/sdk";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { buildSystemPrompt } from "@reverse/coding-agent/system-prompt";
import { resolveEffectiveDelegationBias } from "@reverse/coding-agent/task/prompt-policy";
import { resolveFocusedReverseTools } from "@reverse/coding-agent/tools/reverse-tool-scope";
import {
	planToolCommandPromptDocs,
	renderToolCommandPromptDocs,
	resolveToolCommand,
	type ToolCommandState,
} from "@reverse/coding-agent/tools/tool-commands";
import { isCompactModel } from "@reverse/coding-agent/utils/compact-model";
import { bareSessionOptions } from "./helpers/sdk-bare-session";

function makeModel(provider: string, id: string, family?: string): Model {
	return {
		provider,
		id,
		name: id,
		api: "openai-completions",
		baseUrl: "https://example.invalid",
		reasoning: true,
		input: ["text"],
		cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
		contextWindow: 128_000,
		maxTokens: 8192,
		identity: { class: provider, ...(family ? { family } : {}) },
	} as unknown as Model;
}

describe("compact model adaptation and reverse tool convergence", () => {
	it("classifies flash/compact models and restrains their default delegation bias", () => {
		const deepseekFlash = makeModel("deepseek", "deepseek-flash", "flash");
		const deepseekV4Flash = makeModel("deepseek", "deepseek-v4.1-flash", "flash");
		const deepseekPro = makeModel("deepseek", "deepseek-v4-pro", "pro");

		expect(isCompactModel(deepseekFlash)).toBe(true);
		expect(isCompactModel(deepseekV4Flash)).toBe(true);
		expect(isCompactModel("deepseek/deepseek-flash")).toBe(true);
		expect(isCompactModel(deepseekPro)).toBe(false);
		expect(isCompactModel(undefined)).toBe(false);

		expect(resolveEffectiveDelegationBias(deepseekFlash)).toBe("restrained");
		expect(resolveEffectiveDelegationBias(deepseekPro)).toBe("balanced");
	});

	it("resolves small focused reverse tool bundles per target format and indicators", () => {
		const apkTools = resolveFocusedReverseTools("APK");
		expect(apkTools).toContain("android_package_inspect");
		expect(apkTools).toContain("droidasc");
		expect(apkTools.length).toBeLessThanOrEqual(8);

		const peVmpTools = resolveFocusedReverseTools("PE", ["dotnet", "high_entropy"]);
		expect(peVmpTools).toContain("dotnet_inspect");
		expect(peVmpTools).toContain("vmp_dump");
		expect(peVmpTools).toContain("ghidra_inspect");

		expect(resolveFocusedReverseTools("unknown")).toEqual([]);
	});

	it("groups mounted reverse tools by domain track when compactReverseCatalog is enabled", () => {
		const schema = type({ path: "string" });
		const dummy = (name: string, summary: string): AgentTool<typeof schema> => ({
			name,
			label: name,
			summary,
			description: summary,
			parameters: schema,
			loadMode: "discoverable",
			execute: async () => ({ content: [{ type: "text", text: name }] }),
		});
		const tools = [
			dummy("lsp", "Language server queries"),
			dummy("ghidra_inspect", "Decompile binaries with Ghidra"),
			dummy("android_package_inspect", "Inspect APK packages"),
			dummy("reverse_workflow", "Manage reverse workflow plans"),
		];
		const state: ToolCommandState = {
			tools: new Map(tools.map(tool => [tool.name, tool])),
			mountedNames: new Set(tools.map(tool => tool.name)),
			builtInNames: new Set(tools.map(tool => tool.name)),
			isActive: () => false,
			resolve: name => resolveToolCommand(state, name),
		};

		const docs = planToolCommandPromptDocs(state, "catalog");
		const compactText = renderToolCommandPromptDocs(docs, undefined, { compactReverseCatalog: true });
		expect(compactText).toContain("- `lsp` — Language server queries");
		expect(compactText).toContain("## Reverse-engineering commands");
		expect(compactText).toContain("**Binary / Native**: `ghidra_inspect`");
		expect(compactText).toContain("**Android**: `android_package_inspect`");
		expect(compactText).not.toContain("- `ghidra_inspect` —");
	});

	it("streamlines reverse-engineering ceremony in system prompt when compactModel is true", async () => {
		const compact = (
			await buildSystemPrompt({
				compactModel: true,
				noContextFiles: true,
				skills: [],
				toolNames: ["read", "bash", "triage"],
			})
		).systemPrompt.join("\n\n");
		const full = (
			await buildSystemPrompt({
				compactModel: false,
				noContextFiles: true,
				skills: [],
				toolNames: ["read", "bash", "triage"],
			})
		).systemPrompt.join("\n\n");

		expect(compact).toContain("Start unknown binaries, packages, or artifacts with `triage`");
		expect(compact).toContain(
			"only invoke `reverse_workspace`, `reverse_workflow`, or `evidence` when the user explicitly requests",
		);
		expect(compact).not.toContain('establish an experiment directory with reverse_workspace(action: "begin")');
		expect(compact.length).toBeLessThan(full.length);
	});

	it("has no stale xd:// dispatch instructions in bundled reverse skills", async () => {
		for (const source of BUILTIN_SKILL_SOURCES) {
			const content = await Bun.file(source.path).text();
			expect(content, `${source.name} must not contain stale xd:// guidance`).not.toContain("xd://");
		}
	});

	it("promotes format-specific tools top-level after triage and replaces them cleanly on format switch", async () => {
		const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "reverse-triage-session-"));
		const { session } = await createAgentSession({
			...bareSessionOptions(),
			cwd: tempDir,
			sessionManager: SessionManager.inMemory(tempDir),
			settings: Settings.isolated({ "tools.commands": true, "tools.commandDocs": "catalog" }),
			model: makeModel("deepseek", "deepseek-flash", "flash"),
		});
		try {
			// Cold start: triage is top-level; reverse tools are mounted and grouped compactly in the prompt.
			expect(session.getActiveToolNames()).toContain("triage");
			expect(session.getMountedToolCommandNames()).toContain("elf_inspect");
			expect(session.getMountedToolCommandNames()).toContain("android_package_inspect");
			expect(session.systemPrompt.join("\n")).toContain("## Reverse-engineering commands");

			const elfPath = path.join(tempDir, "sample.elf");
			const elfBuf = new Uint8Array(64);
			elfBuf.set([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0], 0);
			elfBuf[16] = 2;
			elfBuf[18] = 0x3e;
			await fs.writeFile(elfPath, elfBuf);

			const dexPath = path.join(tempDir, "classes.dex");
			const dexBuf = new Uint8Array(112);
			dexBuf.set([0x64, 0x65, 0x78, 0x0a, 0x30, 0x33, 0x35, 0x00], 0); // dex\n035\0
			await fs.writeFile(dexPath, dexBuf);

			const triageTool = session.agent.state.tools.find(t => t.name === "triage");
			expect(triageTool).toBeDefined();

			// Triaging ELF promotes ELF core tools top-level.
			await triageTool!.execute("call-elf", { path: elfPath });
			expect(session.getActiveToolNames()).toContain("elf_inspect");
			expect(session.getActiveToolNames()).toContain("ghidra_inspect");
			expect(session.getMountedToolCommandNames()).not.toContain("elf_inspect");
			expect(session.getMountedToolCommandNames()).toContain("android_package_inspect");

			// Switching to DEX/APK promotes Android core tools and demotes ELF-only tools back to mounted commands.
			await triageTool!.execute("call-dex", { path: dexPath });
			expect(session.getActiveToolNames()).toContain("android_package_inspect");
			expect(session.getActiveToolNames()).toContain("droidasc");
			expect(session.getMountedToolCommandNames()).toContain("elf_inspect");
		} finally {
			await session.dispose();
			await fs.rm(tempDir, { recursive: true, force: true });
		}
	});
});
