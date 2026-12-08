// The plan role's explicit effort must survive model resolution.
import { afterAll, beforeAll, describe, expect, it } from "bun:test";
import { Agent, ThinkingLevel } from "@reverse/agent";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { Settings } from "@reverse/coding-agent/config/settings";
import { AgentSession } from "@reverse/coding-agent/session/agent-session";
import { AuthStorage } from "@reverse/coding-agent/session/auth-storage";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";

import { cfgModelRoles } from "@reverse/coding-agent/config/model-settings";

describe("plan mode thinking level", () => {
	let session: AgentSession;
	let modelRegistry: ModelRegistry;
	let authStorage: AuthStorage;
	let sessionSettings: Settings;

	beforeAll(async () => {
		authStorage = await AuthStorage.create(":memory:");
		authStorage.keys.setRuntime("anthropic", "test-key");
		modelRegistry = new ModelRegistry(authStorage, undefined, { ignoreLocalModelConfig: true });
		sessionSettings = Settings.isolated();
		const sonnet = modelRegistry.find("anthropic", "claude-sonnet-4-5");
		if (!sonnet) throw new Error("Expected claude-sonnet-4-5 to exist in registry");
		session = new AgentSession({
			agent: new Agent({
				initialState: { model: sonnet, systemPrompt: ["Test"], tools: [], messages: [] },
			}),
			sessionManager: SessionManager.inMemory(),
			settings: sessionSettings,
			modelRegistry,
		});
	});

	afterAll(async () => {
		await session.dispose();
		authStorage.close();
	});

	const sonnet = "anthropic/claude-sonnet-4-5";
	it.each([
		["plan", `${sonnet}:xhigh`, ThinkingLevel.XHigh],
		["plan", sonnet, undefined],
		["default", `${sonnet}:medium`, ThinkingLevel.Medium],
	] as const)("resolves the %s role's model and explicit effort from %s", (role, selector, thinking) => {
		cfgModelRoles.override(sessionSettings, { [role]: selector });
		const result = session.resolveRoleModelWithThinking(role);
		expect(result.model).toMatchObject({ provider: "anthropic", id: "claude-sonnet-4-5" });
		expect(result.explicitThinkingLevel).toBe(thinking !== undefined);
		if (thinking !== undefined) expect(result.thinkingLevel).toBe(thinking);
	});

	it("returns no model for an unconfigured plan role", () => {
		cfgModelRoles.override(sessionSettings, {});
		expect(session.resolveRoleModelWithThinking("plan").model).toBeUndefined();
	});
});
