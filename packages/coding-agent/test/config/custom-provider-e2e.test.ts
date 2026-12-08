import { describe, expect, test } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { YAML } from "bun";
import { AuthStorage } from "@reverse/ai";
import { postOpenAIStream } from "@reverse/ai/utils/openai-http";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { fetchDiscoveredProviderModels } from "@reverse/coding-agent/config/model-discovery";
import { resetSettingsForTest, Settings } from "@reverse/coding-agent/config/settings";
import { saveCustomProvider } from "@reverse/coding-agent/config/custom-provider-writer";
import { AgentStorage } from "@reverse/coding-agent/session/agent-storage";
import type { TestTerminal } from "@reverse/tui/testing/terminal";
import { removeWithRetries } from "@reverse/utils";
import { CustomProviderWizard } from "../../src/ui/overlays/panels/custom-provider-wizard";
import {
	CustomProviderWizardModel,
	type CustomProviderWizardOutput,
	type CustomWizardModel,
} from "../../src/ui/overlays/panels/custom-provider-wizard-model";
import { mountOverlay } from "../helpers/overlay-terminal";

async function waitForScreen(term: TestTerminal, predicate: (screen: string) => boolean): Promise<void> {
	for (let i = 0; i < 100; i++) {
		term.render();
		if (predicate(term.screen().join("\n"))) return;
		await Bun.sleep(5);
	}
	throw new Error(`Timed out waiting for screen condition:\n${term.screen().join("\n")}`);
}

describe("custom provider e2e wizard + loopback agent call", () => {
	test("wizard saves config and credentials, reloads registry, and authorizes real loopback request", async () => {
		const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "rev-e2e-provider-"));
		const authStorage = await AuthStorage.create(path.join(tempDir, "agent.db"));
		const modelsYmlPath = path.join(tempDir, "models.yml");
		const modelRegistry = new ModelRegistry(authStorage, modelsYmlPath);
		const _settings = await Settings.init({ cwd: tempDir, agentDir: tempDir });

		let capturedAuthHeader: string = "";
		let receivedPrompt: string = "";

		// 1. Start local loopback test server
		const server = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			async fetch(request) {
				const url = new URL(request.url);
				capturedAuthHeader = request.headers.get("authorization") ?? "";

				if (capturedAuthHeader !== "Bearer loopback-secret-token-xyz") {
					return new Response("Unauthorized", { status: 401 });
				}
				if (url.pathname.endsWith("/models")) {
					return Response.json({
						object: "list",
						data: [
							{
								id: "loopback-model-1",
								display_name: "Loopback Model 1",
								context_length: 128_000,
								max_output_tokens: 4_096,
							},
							{
								id: "loopback-model-2",
								display_name: "Loopback Model 2",
								context_length: 64_000,
								max_output_tokens: 2_048,
							},
						],
					});
				}

				if (url.pathname.endsWith("/chat/completions")) {
					const body = (await request.json()) as { messages?: Array<{ content?: string }> };
					receivedPrompt = body.messages?.[0]?.content ?? "";
					const chunk = {
						id: "chatcmpl-test",
						object: "chat.completion.chunk",
						created: Date.now(),
						model: "loopback-model-1",
						choices: [{ index: 0, delta: { content: "pong from custom provider" }, finish_reason: null }],
					};
					const doneChunk = {
						id: "chatcmpl-test",
						object: "chat.completion.chunk",
						created: Date.now(),
						model: "loopback-model-1",
						choices: [{ index: 0, delta: {}, finish_reason: "stop" }],
					};
					return new Response(
						`data: ${JSON.stringify(chunk)}\n\ndata: ${JSON.stringify(doneChunk)}\n\ndata: [DONE]\n\n`,
						{
							headers: { "content-type": "text/event-stream" },
						},
					);
				}
				return new Response("Not found", { status: 404 });
			},
		});

		try {
			// 2. Drive the CustomProviderWizard
			let _completedConfig: CustomProviderWizardOutput | null = null;
			let cancelled = false;
			const completion = Promise.withResolvers<CustomProviderWizardOutput>();

			const model = new CustomProviderWizardModel(
				{
					existingProviderIds: modelRegistry.getAll().map(m => m.provider),
					fetchModels: opts => fetchDiscoveredProviderModels(opts),
				},
				{
					onComplete: async config => {
						_completedConfig = config;
						try {
							await saveCustomProvider(
								{
									providerId: config.providerId,
									baseUrl: config.baseUrl,
									api: config.api,
									apiKey: config.apiKey,
									models: config.models,
								},
								{
									authStorage,
									modelRegistry,
									agentDir: tempDir,
								},
							);
							completion.resolve(config);
						} catch (err) {
							completion.reject(err);
						}
					},
					onCancel: () => {
						cancelled = true;
					},
				},
			);
			const term = mountOverlay(() => CustomProviderWizard({ model }), { columns: 80 });

			try {
				// Step 1: Provider ID
				term.type("my-loopback-gateway");
				term.press("enter");

				// Step 2: API Protocol (select first: openai-completions)
				term.press("enter");

				// Step 3: Base URL
				term.type(`http://127.0.0.1:${server.port}/v1`);
				term.press("enter");

				// Step 4: API Key (masked)
				term.type("loopback-secret-token-xyz");
				term.press("enter");
				// Step 4 submitted -> triggers fetch -> advances to Step 5 (selectModels)
				await waitForScreen(term, screen => screen.includes("Step 5: Select Models"));

				const selectScreen = term.screen().join("\n");
				expect(selectScreen).toContain("Step 5: Select Models");
				expect(selectScreen).toContain("loopback-model-1");
				expect(selectScreen).toContain("loopback-model-2");

				// Confirm selection (Enter) -> advances to Step 6 (confirm)
				term.press("enter");

				// Confirm step (Enter) -> saves provider
				term.press("enter");
			} finally {
				model.dispose();
				term.dispose();
			}
			const finalConfig = await completion.promise;
			expect(cancelled).toBe(false);
			expect(finalConfig.providerId).toBe("my-loopback-gateway");
			expect(finalConfig.models).toHaveLength(2);
			expect(finalConfig.models[0].id).toBe("loopback-model-1");
			expect(finalConfig.models[1].id).toBe("loopback-model-2");
			// 3. Verify models.yml on disk (NO secret plain text)
			const ymlText = fs.readFileSync(modelsYmlPath, "utf-8");
			expect(ymlText).not.toContain("loopback-secret-token-xyz");
			const parsedYml = YAML.parse(ymlText) as {
				providers: Record<string, { baseUrl: string; api: string; auth: string; apiKey?: string }>;
			};
			expect(parsedYml.providers["my-loopback-gateway"]).toBeDefined();
			expect(parsedYml.providers["my-loopback-gateway"].baseUrl).toBe(`http://127.0.0.1:${server.port}/v1`);
			expect(parsedYml.providers["my-loopback-gateway"].api).toBe("openai-completions");
			expect(parsedYml.providers["my-loopback-gateway"].auth).toBe("apiKey");
			expect(parsedYml.providers["my-loopback-gateway"].apiKey).toBeUndefined();

			// 4. Verify SQLite AuthStorage (agent.db)
			const cred = authStorage.credentials.get("my-loopback-gateway");
			expect(cred).toBeDefined();
			expect(cred?.type).toBe("api_key");
			if (cred?.type === "api_key") {
				expect(cred.key).toBe("loopback-secret-token-xyz");
				expect(cred.source).toBe("login");
			}

			// 5. Verify live modelRegistry without restart
			const foundModel = modelRegistry.find("my-loopback-gateway", "loopback-model-1");
			expect(foundModel).toBeDefined();
			expect(foundModel?.id).toBe("loopback-model-1");
			expect(foundModel?.provider).toBe("my-loopback-gateway");

			// Available in chat scope
			const availableModels = modelRegistry.getAvailable("chat");
			expect(availableModels.some(m => m.provider === "my-loopback-gateway" && m.id === "loopback-model-1")).toBe(
				true,
			);

			// 6. Real agent loopback call with resolved credentials
			const resolvedKey = await modelRegistry.getApiKeyForProvider("my-loopback-gateway");
			expect(resolvedKey).toBe("loopback-secret-token-xyz");

			const streamHandle = await postOpenAIStream<{ choices: Array<{ delta: { content?: string } }> }>({
				url: `http://127.0.0.1:${server.port}/v1/chat/completions`,
				headers: {
					Authorization: `Bearer ${resolvedKey}`,
				},
				body: {
					model: "loopback-model-1",
					messages: [{ role: "user", content: "hello rev agent" }],
				},
				signal: AbortSignal.timeout(5000),
			});

			let responseContent = "";
			for await (const event of streamHandle.events) {
				const delta = event.choices?.[0]?.delta?.content;
				if (delta) responseContent += delta;
			}

			expect(capturedAuthHeader).toBe("Bearer loopback-secret-token-xyz");
			expect(receivedPrompt).toBe("hello rev agent");
			expect(responseContent).toBe("pong from custom provider");
		} finally {
			server.stop(true);
			authStorage.close();
			resetSettingsForTest();
			AgentStorage.close();
			await removeWithRetries(tempDir);
		}
	});

	test("wizard cancellation does not mutate models.yml or credentials", async () => {
		const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "rev-cancel-test-"));
		const authStorage = await AuthStorage.create(path.join(tempDir, "agent.db"));
		const modelsYmlPath = path.join(tempDir, "models.yml");

		try {
			let cancelled = false;
			const model = new CustomProviderWizardModel(
				{
					fetchModels: async () => [],
				},
				{
					onComplete: () => {},
					onCancel: () => {
						cancelled = true;
					},
				},
			);
			const term = mountOverlay(() => CustomProviderWizard({ model }), { columns: 80 });
			try {
				// Fill step 1
				term.type("cancel-me");
				// User presses Esc on step 1
				term.press("escape");
			} finally {
				model.dispose();
				term.dispose();
			}
			expect(cancelled).toBe(true);
			expect(fs.existsSync(modelsYmlPath)).toBe(false);
			expect(authStorage.credentials.has("cancel-me")).toBe(false);
		} finally {
			authStorage.close();
			fs.rmSync(tempDir, { recursive: true, force: true });
		}
	});

	test("wizard renders Chinese labels when zh-CN locale is passed", async () => {
		const model = new CustomProviderWizardModel(
			{
				fetchModels: async () => [
					{
						id: "zh-model-1",
						name: "中文模型 1",
						contextWindow: 128000,
						contextSource: "catalog",
						maxTokens: 4096,
						maxTokensSource: "catalog",
					},
					{
						id: "zh-model-2",
						name: "中文模型 2",
					},
				],
			},
			{
				onComplete: () => {},
				onCancel: () => {},
			},
			"zh-CN",
		);
		const term = mountOverlay(() => CustomProviderWizard({ model }), { columns: 80 });
		try {
			expect(model.title).toBe("添加自定义大模型提供商");
			const renderedStep1 = term.screen().join("\n");
			expect(renderedStep1).toContain("第 1 步：提供商标识");
			expect(renderedStep1).toContain("提供商标识 (Provider ID)：");
			expect(renderedStep1).toContain("例如 my-gateway, deepseek, local-vllm");

			// Advance to Step 2
			term.type("my-zh-provider");
			term.press("enter");
			const renderedStep2 = term.screen().join("\n");
			expect(renderedStep2).toContain("第 2 步：选择 API 协议");
			expect(renderedStep2).toContain("OpenAI 新版 Responses 协议");
			expect(renderedStep2).toContain("⏎");
			expect(renderedStep2).toContain("⎋");

			// Advance to Step 3
			term.press("enter");
			const renderedStep3 = term.screen().join("\n");
			expect(renderedStep3).toContain("第 3 步：端点地址");
			expect(renderedStep3).toContain("API 基础端点地址 (Base URL)：");

			// Advance to Step 4
			term.type("https://api.zh.example.com/v1");
			term.press("enter");
			const renderedStep4 = term.screen().join("\n");
			expect(renderedStep4).toContain("第 4 步：API 密钥");
			expect(renderedStep4).toContain("API 密钥（可选）：");
			term.press("enter");

			// Step 4 submitted -> advances to Step 5 (selectModels)
			await waitForScreen(term, screen => screen.includes("第 5 步：选择模型"));
			const renderedStep5 = term.screen().join("\n");
			expect(renderedStep5).toContain("第 5 步：选择模型");
			expect(renderedStep5).toContain("中文模型 1");
			expect(renderedStep5).toContain("ctx: 未知 (运行时使用默认值)");
		} finally {
			model.dispose();
			term.dispose();
		}
	});

	test("deferred fetch cancellation / restart ignores late completion and prevents overwriting state", async () => {
		const slowFetchDeferred = Promise.withResolvers<CustomWizardModel[]>();
		const fastFetchDeferred = Promise.withResolvers<CustomWizardModel[]>();
		let fetchCallCount = 0;

		const model = new CustomProviderWizardModel(
			{
				fetchModels: async () => {
					fetchCallCount += 1;
					if (fetchCallCount === 1) {
						return await slowFetchDeferred.promise;
					}
					return await fastFetchDeferred.promise;
				},
			},
			{
				onComplete: () => {},
				onCancel: () => {},
			},
		);
		const term = mountOverlay(() => CustomProviderWizard({ model }), { columns: 80 });
		try {
			// Step 1: Provider ID
			term.type("race-provider");
			term.press("enter");
			// Step 2: Protocol
			term.press("enter");
			// Step 3: Base URL
			term.type("https://first.example.com/v1");
			term.press("enter");
			// Step 4: API Key -> starts fetch 1 (slow)
			term.press("enter");

			expect(fetchCallCount).toBe(1);
			// Esc cancels slow fetch and returns to Step 4
			term.press("escape");

			// Change URL to second endpoint
			term.press("escape"); // Back to Step 3
			// Replace existing URL text via model paste/clear or backspace: selectModels/input keeps existing text
			for (let i = 0; i < "https://first.example.com/v1".length; i++) term.press("backspace");
			term.type("https://second.example.com/v1");
			term.press("enter");
			term.press("enter"); // Step 4 submitted -> starts fetch 2 (fast)

			expect(fetchCallCount).toBe(2);

			// Fast fetch completes with model-b
			fastFetchDeferred.resolve([{ id: "model-b", name: "Model B" }]);
			await waitForScreen(term, screen => screen.includes("Step 5: Select Models"));

			// Wizard is now on selectModels with model-b
			const screenAfterFast = term.screen().join("\n");
			expect(screenAfterFast).toContain("Step 5: Select Models");
			expect(screenAfterFast).toContain("model-b");

			// Stale slow fetch completes late with model-a
			slowFetchDeferred.resolve([{ id: "stale-model-a", name: "Stale Model A" }]);
			await Promise.resolve();
			await Promise.resolve();
			term.render();

			// Stale result must NOT overwrite active selections
			const screenAfterStale = term.screen().join("\n");
			expect(screenAfterStale).toContain("model-b");
			expect(screenAfterStale).not.toContain("stale-model-a");
		} finally {
			model.dispose();
			term.dispose();
		}
	});

	test("multi-select requires at least one model before confirming", async () => {
		const model = new CustomProviderWizardModel(
			{
				fetchModels: async () => [{ id: "lone-model", name: "Lone Model" }],
			},
			{
				onComplete: () => {},
				onCancel: () => {},
			},
		);
		const term = mountOverlay(() => CustomProviderWizard({ model }), { columns: 80 });
		try {
			term.type("min-select-p");
			term.press("enter");
			term.press("enter");
			term.type("https://example.com/v1");
			term.press("enter");
			term.press("enter"); // Enters fetching -> selectModels
			await waitForScreen(term, screen => screen.includes("Step 5: Select Models"));

			// Initially lone-model is checked. Press Space to uncheck it.
			term.press("space");
			expect(term.screen().join("\n")).toContain("[ ] lone-model");
			expect(term.screen().join("\n")).toContain("[0/1 selected]");

			// Try to submit with 0 models checked
			term.press("enter");

			// Must remain on Step 5 with error
			const screenWithError = term.screen().join("\n");
			expect(screenWithError).toContain("Step 5: Select Models");
			expect(screenWithError).toContain("Please select at least one model.");
			expect(screenWithError).not.toContain("Confirm Configuration");

			// Press Space to re-check
			term.press("space");
			expect(term.screen().join("\n")).toContain("[x] lone-model");
			expect(term.screen().join("\n")).toContain("[1/1 selected]");

			// Now Enter advances to Confirm
			term.press("enter");
			const confirmScreen = term.screen().join("\n");
			expect(confirmScreen).toContain("Confirm Configuration");
			expect(confirmScreen).toContain("lone-model");
		} finally {
			model.dispose();
			term.dispose();
		}
	});
});
