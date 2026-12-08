import { afterEach } from "bun:test";
import { type } from "@reverse/reversetype";
import {
	Agent,
	type AgentMessage,
	type AgentOptions,
	type AgentState,
	type AgentTool,
	type StreamFn,
} from "@reverse/agent";
import type { AssistantMessage, Model } from "@reverse/ai";
import { createMockModel, type MockModel, type MockModelOptions } from "@reverse/ai/providers/mock";
import { closeModelCache } from "@reverse/catalog/model-cache";
import { getBundledModel } from "@reverse/catalog/models";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { Settings } from "@reverse/coding-agent/config/settings";
import type { ExtensionFactory } from "@reverse/coding-agent/extensibility/extensions";
import { ExtensionRuntime, loadExtensionFromFactory } from "@reverse/coding-agent/extensibility/extensions/loader";
import { ExtensionRunner } from "@reverse/coding-agent/extensibility/extensions/runner";
import { AgentSession, type AgentSessionConfig } from "@reverse/coding-agent/session/agent-session";
import { AgentStorage } from "@reverse/coding-agent/session/agent-storage";
import type { AuthStorage } from "@reverse/coding-agent/session/auth-storage";
import { HistoryStorage } from "@reverse/coding-agent/session/history-storage";
import { convertToLlm } from "@reverse/coding-agent/session/messages";
import { closeSessionIndex } from "@reverse/coding-agent/session/session-index";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { closeTranscriptIndex } from "@reverse/coding-agent/session/transcript-index";
import { EventBus } from "@reverse/coding-agent/utils/event-bus";
import { TempDir } from "@reverse/utils";
import { createInMemoryAuthStorage } from "./agent-session-setup";

export const ZERO_USAGE = {
	input: 0,
	output: 0,
	cacheRead: 0,
	cacheWrite: 0,
	totalTokens: 0,
	cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
} satisfies AssistantMessage["usage"];

/** The bundled Claude Sonnet 4.5 model most session tests run on. */
export function sonnet(): Model {
	const model = getBundledModel("anthropic", "claude-sonnet-4-5");
	if (!model) throw new Error("Expected bundled claude-sonnet-4-5");
	return model;
}

/** An assistant message attributed to `model`; stop reason follows the content unless overridden. */
export function assistantMessage(
	model: Model,
	content: AssistantMessage["content"],
	overrides: Partial<AssistantMessage> = {},
): AssistantMessage {
	return {
		role: "assistant",
		content,
		api: model.api,
		provider: model.provider,
		model: model.id,
		usage: ZERO_USAGE,
		stopReason: content.some(block => block.type === "toolCall") ? "toolUse" : "stop",
		timestamp: Date.now(),
		...overrides,
	};
}

/** A parameterless tool; returns "ok" unless `execute` is given. */
export function stubTool(name: string, execute?: AgentTool["execute"]): AgentTool {
	return {
		name,
		label: name,
		description: `${name} fixture`,
		parameters: type({}),
		execute: execute ?? (async () => ({ content: [{ type: "text", text: "ok" }] })),
	};
}

export interface SessionOptions extends Partial<Omit<AgentSessionConfig, "agent" | "settings">> {
	model?: Model;
	tools?: AgentState["tools"];
	messages?: AgentMessage[];
	systemPrompt?: string[];
	/** Scripted mock responses; ignored when `streamFn` is given. Defaults to always answering "Done". */
	mock?: MockModelOptions;
	streamFn?: StreamFn;
	/** Settings instance or isolated overrides; defaults to `{ "compaction.enabled": false }`. */
	settings?: Settings | Record<string, unknown>;
	/** Pin the `default` model role to the session model. */
	defaultRole?: boolean;
	agent?: Partial<AgentOptions>;
}

export interface CreatedSession {
	session: AgentSession;
	agent: Agent;
	mock: MockModel;
	settings: Settings;
}

/**
 * Per-test AgentSession scaffolding: a lazy temp dir, in-memory auth seeded with
 * runtime `keys`, a model registry, and disposal of every created session.
 */
export function useSessionHarness(keys: Record<string, string> = { anthropic: "test-key" }) {
	let dir: TempDir | undefined;
	let auth: AuthStorage | undefined;
	let registry: ModelRegistry | undefined;
	const cleanups: Array<() => unknown> = [];

	afterEach(async () => {
		for (const cleanup of cleanups.splice(0).reverse()) await cleanup();
		registry = undefined;
		auth?.close();
		auth = undefined;
		closeSessionIndex();
		closeTranscriptIndex();
		HistoryStorage.close();
		AgentStorage.close();
		closeModelCache();
		await dir?.remove();
		dir = undefined;
	});

	const getDir = (): TempDir => {
		dir ??= TempDir.createSync("@pi-session-harness-");
		return dir;
	};
	const getAuth = (): AuthStorage => {
		if (!auth) {
			auth = createInMemoryAuthStorage();
			for (const provider in keys) auth.keys.setRuntime(provider, keys[provider]);
		}
		return auth;
	};
	const getRegistry = (): ModelRegistry => {
		registry ??= new ModelRegistry(getAuth(), getDir().join("models.yml"));
		return registry;
	};

	return {
		get dir(): TempDir {
			return getDir();
		},
		get auth(): AuthStorage {
			return getAuth();
		},
		get registry(): ModelRegistry {
			return getRegistry();
		},
		/** Run `cleanup` after the current test, before the harness's own state is torn down. */
		defer(cleanup: () => unknown): void {
			cleanups.push(cleanup);
		},
		create(options: SessionOptions = {}): CreatedSession {
			const {
				model = sonnet(),
				tools = [],
				messages = [],
				systemPrompt = ["Test"],
				mock: mockOptions,
				streamFn,
				settings: settingsOption = { "compaction.enabled": false },
				defaultRole,
				agent: agentOptions,
				...config
			} = options;
			const mock = createMockModel(mockOptions ?? { handler: { content: ["Done"] } });
			const agent = new Agent({
				getApiKey: () => "test-key",
				initialState: { model, systemPrompt, tools, messages },
				convertToLlm,
				streamFn: streamFn ?? mock.stream,
				...agentOptions,
			});
			const settings = settingsOption instanceof Settings ? settingsOption : Settings.isolated(settingsOption);
			if (defaultRole) settings.setModelRole("default", `${model.provider}/${model.id}`);
			const session = new AgentSession({
				...config,
				agent,
				sessionManager: config.sessionManager ?? SessionManager.inMemory(getDir().path()),
				modelRegistry: config.modelRegistry ?? getRegistry(),
				settings,
			});
			cleanups.push(() => session.dispose());
			return { session, agent, mock, settings };
		},
		/** An extension runner loaded from one inline factory. */
		async extensions(
			factory: ExtensionFactory,
			sessionManager: SessionManager,
			modelRegistry: ModelRegistry = getRegistry(),
		): Promise<ExtensionRunner> {
			const runtime = new ExtensionRuntime();
			const cwd = getDir().path();
			const extension = await loadExtensionFromFactory(factory, cwd, new EventBus(), runtime, "test-extension");
			return new ExtensionRunner([extension], runtime, cwd, sessionManager, modelRegistry);
		},
	};
}
