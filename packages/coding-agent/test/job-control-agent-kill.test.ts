import { describe, expect, it } from "bun:test";
import { createMockModel } from "@reverse/ai/providers/mock";
import { Agent } from "@reverse/agent";
import { AsyncJobManager } from "@reverse/coding-agent/async/job-manager";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { Settings } from "@reverse/coding-agent/config/settings";
import { parseInternalUrl } from "@reverse/coding-agent/internal-urls/parse";
import { ProcProtocolHandler } from "@reverse/coding-agent/internal-urls/proc-protocol";
import { AgentRegistry } from "@reverse/coding-agent/registry/agent-registry";
import { AgentSession } from "@reverse/coding-agent/session/agent-session";
import { isUserInterruptAbort } from "@reverse/coding-agent/session/messages";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import type { ToolSession } from "@reverse/coding-agent/tools";
import type { AssistantMessage } from "@reverse/ai";
import { TempDir } from "@reverse/utils";
import { createInMemoryAuthStorage } from "./helpers/agent-session-setup";
import { getTestModel } from "./helpers/model-fixtures";

describe("proc://<id>/kill of a running subagent", () => {
	it("records the parent agent's kill on the child's transcript instead of a user interrupt", async () => {
		using tempDir = TempDir.createSync("@pi-agent-kill-label-");
		const authStorage = createInMemoryAuthStorage();
		authStorage.keys.setRuntime("anthropic", "test-key");
		const model = getTestModel("anthropic");
		const streaming = Promise.withResolvers<void>();
		const endedAssistants: AssistantMessage[] = [];
		const mock = createMockModel({
			responses: [
				() => {
					streaming.resolve();
					return { content: ["working"], delayMs: 60_000 };
				},
			],
		});
		const child = new AgentSession({
			agent: new Agent({
				getApiKey: () => "test-key",
				initialState: { model, systemPrompt: ["Test"], tools: [] },
				streamFn: mock.stream,
			}),
			sessionManager: SessionManager.inMemory(),
			settings: Settings.isolated({ "compaction.enabled": false }),
			modelRegistry: new ModelRegistry(authStorage, tempDir.join("models.yml")),
		});
		child.agent.subscribe(event => {
			if (event.type === "message_end" && event.message.role === "assistant") endedAssistants.push(event.message);
		});
		const registry = new AgentRegistry();
		registry.register({ id: "Worker", displayName: "Worker", kind: "sub", parentId: "Main", session: child });
		const manager = new AsyncJobManager({});
		const parent = {
			cwd: process.cwd(),
			hasUI: false,
			getAgentId: () => "Main",
			asyncJobManager: manager,
			agentRegistry: registry,
			settings: Settings.isolated({ "launch.enabled": false }),
		} as unknown as ToolSession;
		try {
			void child.prompt("work until stopped");
			await streaming.promise;

			const killed = await new ProcProtocolHandler().write(parseInternalUrl("proc://Worker/kill"), "", {
				session: parent,
			});
			expect(killed.details?.proc).toMatchObject({ cancelled: [{ id: "Worker", status: "cancelled" }] });

			const aborted = endedAssistants.findLast(message => message.stopReason === "aborted");
			if (!aborted) throw new Error("Expected aborted assistant turn");
			expect(aborted.errorMessage).toBe("Stopped by parent agent");
			// The kill still counts as a deliberate interrupt, so runtime handling is unchanged.
			expect(isUserInterruptAbort(aborted)).toBe(true);
		} finally {
			await child.dispose();
			await manager.dispose();
			authStorage.close();
		}
	});
});
