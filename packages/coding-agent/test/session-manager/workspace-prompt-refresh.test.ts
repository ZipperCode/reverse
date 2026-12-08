import { expect, it } from "bun:test";
import * as fs from "node:fs";
import * as path from "node:path";
import { createMockModel, registerMockApi } from "@reverse/ai/providers/mock";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { Settings } from "@reverse/coding-agent/config/settings";
import { createAgentSession } from "@reverse/coding-agent/sdk";
import { AuthStorage } from "@reverse/coding-agent/session/auth-storage";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { TempDir } from "@reverse/utils";
import { ReverseWorkflowTool, ReverseWorkspaceTool, type ToolSession } from "@reverse/coding-agent/tools";
import { ReverseWorkflowStore } from "@reverse/coding-agent/reverse-workflow";

import { cfgWorkspaceAdditionalDirectories } from "@reverse/coding-agent/session/context-settings";

registerMockApi();

// sessionManager state updates immediately (so `/dirs` reflects it), but the system prompt's
// <workspace-roots> block only changes on the next refreshBaseSystemPrompt / settings watch rebuild.
it("lists /add-dir and live workspace.additionalDirectories roots in the system prompt", async () => {
	using dir = TempDir.createSync("@ws-prompt-");
	const auth = await AuthStorage.create(path.join(dir.path(), "auth.db"));
	try {
		auth.keys.setRuntime("mock", "test-key");
		const [cliDir, addedDir, settingDir] = ["cli", "added", "setting"].map(name => path.join(dir.path(), name));
		for (const d of [cliDir, addedDir, settingDir]) fs.mkdirSync(d, { recursive: true });
		const model = createMockModel({ id: "text", handler: () => ({ content: ["ok"] }) });
		const settings = Settings.isolated({
			"compaction.enabled": false,
			"todo.enabled": false,
			"retry.enabled": false,
		});
		const sessionManager = SessionManager.inMemory(dir.path());
		const { session } = await createAgentSession({
			cwd: dir.path(),
			agentDir: dir.path(),
			additionalDirectories: [cliDir],
			authStorage: auth,
			modelRegistry: new ModelRegistry(auth, path.join(dir.path(), "models.yml")),
			model,
			settings,
			sessionManager,
			disableExtensionDiscovery: true,
			enableMCP: false,
			enableLsp: false,
			skills: [],
			rules: [],
			contextFiles: [],
		});
		const lastSystemPrompt = async (): Promise<string> => {
			await session.prompt("noop");
			return (model.calls?.at(-1)?.context?.systemPrompt as string[] | undefined)?.join("\n") ?? "";
		};
		// Let the coalesced settings watch run, then drain the prompt rebuild it queued.
		const setSettingDirs = async (dirs: string[]): Promise<void> => {
			cfgWorkspaceAdditionalDirectories.set(settings, dirs);
			await Bun.sleep(0);
			await session.runToolRegistryMutation(async () => {});
		};
		try {
			await sessionManager.addWorkspaceDirectory(addedDir);
			await session.refreshBaseSystemPrompt();
			expect(sessionManager.getAdditionalDirectories()).toEqual([cliDir, addedDir]);
			const added = await lastSystemPrompt();
			expect(added).toContain("<workspace-roots>");
			expect(added).toContain(cliDir);
			expect(added).toContain(addedDir);

			await setSettingDirs([settingDir]);
			expect(sessionManager.getAdditionalDirectories()).toEqual([cliDir, addedDir, settingDir]);
			expect(await lastSystemPrompt()).toContain(settingDir);

			await setSettingDirs([]);
			expect(sessionManager.getAdditionalDirectories()).toEqual([cliDir, addedDir]);
			const cleared = await lastSystemPrompt();
			expect(cleared).not.toContain(settingDir);
			expect(cleared).toContain(cliDir);
			expect(cleared).toContain(addedDir);
		} finally {
			await session.dispose();
		}
	} finally {
		auth.close();
	}
});

it("loads historical experiments into new sessions and refreshes only dynamic project context", async () => {
	const dir = TempDir.createSync("@investigation-prompt-");
	const auth = await AuthStorage.create(path.join(dir.path(), "auth.db"));
	const model = createMockModel({ id: "text", handler: () => ({ content: ["ok"] }) });
	const settings = Settings.isolated({
		"compaction.enabled": false,
		"todo.enabled": false,
		"retry.enabled": false,
		"tools.commands": false,
	});
	const openSession = async () =>
		(
			await createAgentSession({
				cwd: dir.path(),
				agentDir: dir.path(),
				authStorage: auth,
				modelRegistry: new ModelRegistry(auth, path.join(dir.path(), "models.yml")),
				model,
				settings,
				sessionManager: SessionManager.inMemory(dir.path()),
				disableExtensionDiscovery: true,
				enableMCP: false,
				enableLsp: false,
				skills: [],
				rules: [],
				contextFiles: [],
			})
		).session;
	try {
		auth.keys.setRuntime("mock", "test-key");
		const initial = await openSession();
		let initialPrompt: string[];
		try {
			await initial.prompt("noop");
			initialPrompt = model.calls?.at(-1)?.context?.systemPrompt as string[];
			expect(initialPrompt.join("\n")).not.toContain("<investigation-brief>");
			expect(fs.existsSync(path.join(dir.path(), ".reverse"))).toBe(false);
		} finally {
			await initial.dispose();
		}

		const target = path.join(dir.path(), "sample.js");
		fs.writeFileSync(target, "function observedCall() { return 1; }\n");
		const toolSession: ToolSession = {
			cwd: dir.path(),
			hasUI: true,
			settings,
			getSessionFile: () => null,
			getSessionSpawns: () => "*",
		};
		const created = await new ReverseWorkflowTool(toolSession).execute("create", {
			action: "create",
			target,
			format: "JS",
			goal: "Inspect historical caller",
		});
		const workflow = created.details.workflow!;
		const workspace = new ReverseWorkspaceTool(toolSession);
		const begun = await workspace.execute("begin", {
			action: "begin",
			workflow_id: workflow.id,
			step_id: workflow.steps[0].id,
			purpose: "Compare prior caller observation",
			command: "bun caller.js",
		});
		await workspace.execute("record", {
			action: "record",
			workflow_id: workflow.id,
			run_id: begun.details.run_id!,
			exit_code: 1,
			summary: "Missing triggering input; next inspect event parameters",
		});

		const resumed = await openSession();
		try {
			await resumed.prompt("noop");
			const historical = model.calls?.at(-1)?.context?.systemPrompt as string[];
			expect(historical[0]).toBe(initialPrompt![0]);
			expect(historical.join("\n")).toContain("<investigation-brief>");
			expect(historical.join("\n")).toContain("Compare prior caller observation");
			expect(historical.join("\n")).toContain("Missing triggering input");
			expect(historical.join("\n")).toContain(workflow.target_sha256!);

			fs.writeFileSync(begun.details.paths!.run_json, "{broken json");
			await resumed.refreshBaseSystemPrompt();
			await resumed.prompt("noop");
			const refreshed = model.calls?.at(-1)?.context?.systemPrompt as string[];
			expect(refreshed[0]).toBe(initialPrompt![0]);
			expect(refreshed.join("\n")).not.toContain("Missing triggering input");
			expect(refreshed.join("\n")).toContain("<investigation-brief>");
		} finally {
			await resumed.dispose();
		}
	} finally {
		fs.rmSync(new ReverseWorkflowStore({ repositoryRoot: dir.path() }).projectDirectory, {
			recursive: true,
			force: true,
		});
		auth.close();
		dir.removeSync();
	}
});
