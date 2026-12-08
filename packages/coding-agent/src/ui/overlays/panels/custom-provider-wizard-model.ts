/**
 * Custom Provider Add/Manage Wizard Model
 *
 * Interactive multi-step state machine for configuring custom OpenAI/Anthropic-compatible providers.
 * Supports automatic model discovery from endpoints with searchable multiselect,
 * displaying real metadata and omitting unknown limits from persistent config.
 */
import type { Api } from "@reverse/ai";
import { type Signal, signal, type TextEdit } from "@reverse/tui";
import { replaceTabs } from "@reverse/tui/text/width";
import { resolveEffectiveLocale, type SupportedLocale } from "@reverse/utils/i18n";
import { getKeybindings } from "../../../config/keybindings/keybindings";
import { listKeyId } from "../../../config/keybindings/matchers";

export interface CustomWizardModel {
	id: string;
	name: string;
	contextWindow?: number;
	contextSource?: "endpoint" | "catalog" | "configured";
	maxTokens?: number;
	maxTokensSource?: "endpoint" | "catalog" | "configured";
	input?: ("text" | "image")[];
	reasoning?: boolean;
}

export interface CustomProviderWizardOutput {
	providerId: string;
	api: Api;
	baseUrl: string;
	apiKey?: string;
	models: CustomWizardModel[];
}

export interface CustomProviderWizardDeps {
	existingProviderIds?: readonly string[];
	validateProviderId?(id: string): string | undefined;
	fetchModels(options: {
		baseUrl: string;
		api: Api;
		apiKey?: string;
		signal?: AbortSignal;
	}): Promise<CustomWizardModel[]>;
	managedProvider?: CustomProviderWizardOutput;
}

export type CustomProviderWizardStep =
	| "providerId"
	| "api"
	| "baseUrl"
	| "apiKey"
	| "fetching"
	| "selectModels"
	| "confirm";

export interface CustomProviderWizardCallbacks {
	onComplete(config: CustomProviderWizardOutput): void | Promise<void>;
	onCancel(): void;
}

export interface ApiProtocolChoice {
	readonly value: Api;
	readonly label: string;
	readonly description: string;
}

export interface LineFieldState {
	text: string;
	cursor: number;
}

export function formatProvenance(
	source: "endpoint" | "catalog" | "configured" | undefined,
	t: (en: string, zh: string) => string,
): string {
	if (source === "endpoint") return t("endpoint", "端点声明");
	if (source === "catalog") return t("catalog", "官方目录");
	return t("configured", "已配置");
}

export function formatModelMetadata(m: CustomWizardModel, t: (en: string, zh: string) => string): string {
	const metaParts: string[] = [];
	if (m.contextWindow !== undefined) {
		const src = formatProvenance(m.contextSource, t);
		metaParts.push(`ctx: ${m.contextWindow} (${src})`);
	} else {
		metaParts.push(t("ctx: unknown (runtime defaults apply)", "ctx: 未知 (运行时使用默认值)"));
	}
	if (m.maxTokens !== undefined) {
		const src = formatProvenance(m.maxTokensSource, t);
		metaParts.push(`max: ${m.maxTokens} (${src})`);
	} else {
		metaParts.push(t("max: unknown (output fallback applies)", "max: 未知 (运行时使用默认输出上限)"));
	}
	if (m.input && m.input.length > 0) {
		metaParts.push(`[${m.input.join(", ")}]`);
	}
	if (m.reasoning) {
		metaParts.push("reasoning");
	}
	return metaParts.join(" · ");
}

function mergeModelMetadata(existing: CustomWizardModel, discovered: CustomWizardModel): CustomWizardModel {
	return {
		id: existing.id,
		name: existing.name || discovered.name,
		contextWindow: existing.contextWindow ?? discovered.contextWindow,
		contextSource: existing.contextWindow !== undefined ? existing.contextSource : discovered.contextSource,
		maxTokens: existing.maxTokens ?? discovered.maxTokens,
		maxTokensSource: existing.maxTokens !== undefined ? existing.maxTokensSource : discovered.maxTokensSource,
		input: existing.input ?? discovered.input,
		reasoning: existing.reasoning ?? discovered.reasoning,
	};
}

export class CustomProviderWizardModel {
	readonly rev: Signal<number> = signal(0);
	readonly locale: SupportedLocale;
	readonly isManageMode: boolean;

	step: CustomProviderWizardStep = "providerId";
	providerId = "";
	api: Api = "openai-completions";
	baseUrl = "";
	apiKey = "";

	field: LineFieldState = { text: "", cursor: 0 };
	searchField: LineFieldState = { text: "", cursor: 0 };
	selectedIndex = 0;
	modelSelectedIndex = 0;

	discoveredModels: CustomWizardModel[] = [];
	selectedModelIds: Set<string> = new Set();
	initialManagedModels: Map<string, CustomWizardModel> = new Map();

	fetchError: string | null = null;
	validationError: string | null = null;
	saving = false;

	#deps: CustomProviderWizardDeps;
	#callbacks: CustomProviderWizardCallbacks;
	#fetchAbort: AbortController | null = null;
	#fetchGeneration = 0;
	#disposed = false;
	#rev = 0;

	constructor(deps: CustomProviderWizardDeps, callbacks: CustomProviderWizardCallbacks, locale?: SupportedLocale) {
		this.#deps = deps;
		this.#callbacks = callbacks;
		this.locale = locale ?? resolveEffectiveLocale();
		this.isManageMode = Boolean(deps.managedProvider);

		if (this.isManageMode && deps.managedProvider) {
			this.providerId = deps.managedProvider.providerId;
			this.api = deps.managedProvider.api;
			this.baseUrl = deps.managedProvider.baseUrl;
			this.apiKey = deps.managedProvider.apiKey ?? "";
			const initialModels = deps.managedProvider.models ?? [];
			this.discoveredModels = [...initialModels];
			this.selectedModelIds = new Set(initialModels.map(m => m.id));
			this.initialManagedModels = new Map(initialModels.map(m => [m.id, m]));
			this.step = "selectModels";
		} else {
			this.field = { text: this.providerId, cursor: this.providerId.length };
		}
	}

	t = (en: string, zh: string): string => (this.locale === "zh-CN" ? zh : en);

	touch(): void {
		this.rev.set(++this.#rev);
	}

	get title(): string {
		return this.isManageMode
			? this.t("Manage Custom Model Provider", "管理自定义大模型提供商")
			: this.t("Add Custom Model Provider", "添加自定义大模型提供商");
	}

	get isInputStep(): boolean {
		return this.step === "providerId" || this.step === "baseUrl" || this.step === "apiKey";
	}

	get isSecretInput(): boolean {
		return this.step === "apiKey";
	}

	get apiChoices(): readonly ApiProtocolChoice[] {
		return [
			{
				value: "openai-completions",
				label: "OpenAI Chat Completions",
				description: this.t(
					"Standard chat completions protocol (POST /chat/completions)",
					"标准聊天补全协议 (POST /chat/completions)，兼容绝大多数 OpenAI 兼容服务",
				),
			},
			{
				value: "openai-responses",
				label: "OpenAI Responses",
				description: this.t(
					"OpenAI Responses protocol (POST /responses)",
					"OpenAI 新版 Responses 协议 (POST /responses)",
				),
			},
			{
				value: "anthropic-messages",
				label: "Anthropic Messages",
				description: this.t(
					"Anthropic Messages protocol (POST /messages)",
					"Anthropic Messages 协议 (POST /messages)",
				),
			},
		];
	}

	getFilteredDiscoveredModels(): CustomWizardModel[] {
		const query = this.searchField.text.trim().toLowerCase();
		if (!query) return this.discoveredModels;
		return this.discoveredModels.filter(
			m => m.id.toLowerCase().includes(query) || (m.name && m.name.toLowerCase().includes(query)),
		);
	}

	#setFieldValue(value: string): void {
		this.field = { text: value, cursor: value.length };
	}

	#goToStep(step: CustomProviderWizardStep): void {
		this.validationError = null;
		this.step = step;
		switch (step) {
			case "providerId":
				this.#setFieldValue(this.providerId);
				break;
			case "api":
				this.selectedIndex = Math.max(
					0,
					this.apiChoices.findIndex(choice => choice.value === this.api),
				);
				break;
			case "baseUrl":
				this.#setFieldValue(
					this.baseUrl || (this.api === "anthropic-messages" ? "https://api.anthropic.com/v1" : ""),
				);
				break;
			case "apiKey":
				this.#setFieldValue(this.apiKey);
				break;
			case "selectModels":
				this.searchField = { text: "", cursor: 0 };
				this.modelSelectedIndex = 0;
				break;
			default:
				break;
		}
		this.touch();
	}

	cancel(): void {
		this.#fetchAbort?.abort();
		this.#callbacks.onCancel();
	}

	dispose(): void {
		this.#disposed = true;
		this.#fetchAbort?.abort();
	}

	key(id: string, text?: string): boolean {
		if (this.saving) return true;
		if (id === "ctrl+c") {
			this.cancel();
			return true;
		}
		if (this.isInputStep) {
			if (getKeybindings().matchesId(id, "tui.input.submit") || id === "enter" || id === "return") {
				this.#submitInput();
				return true;
			}
			if (getKeybindings().matchesId(id, "app.interrupt") || id === "escape") {
				this.#goBack();
				return true;
			}
			return id === "tab";
		}

		if (this.step === "fetching") {
			if (getKeybindings().matchesId(id, "app.interrupt") || id === "escape") {
				this.#goBack();
				return true;
			}
			if (this.fetchError && (id === "enter" || id === "return" || id.toLowerCase() === "r")) {
				this.triggerRefresh();
				return true;
			}
			return true;
		}

		if (this.step === "selectModels") {
			const items = this.getFilteredDiscoveredModels();
			if (id === "space" || text === " ") {
				const current = items[this.modelSelectedIndex];
				if (current) {
					if (this.selectedModelIds.has(current.id)) {
						this.selectedModelIds.delete(current.id);
					} else {
						this.selectedModelIds.add(current.id);
					}
					this.validationError = null;
					this.touch();
				}
				return true;
			}
			const nav = listKeyId(id);
			if (nav === "up") {
				if (items.length > 0) {
					this.modelSelectedIndex = (this.modelSelectedIndex - 1 + items.length) % items.length;
					this.touch();
				}
				return true;
			}
			if (nav === "down") {
				if (items.length > 0) {
					this.modelSelectedIndex = (this.modelSelectedIndex + 1) % items.length;
					this.touch();
				}
				return true;
			}
			if (nav === "escape" || getKeybindings().matchesId(id, "app.interrupt")) {
				this.#goBack();
				return true;
			}
			if (
				this.isManageMode &&
				(id === "ctrl+r" || (this.searchField.text.length === 0 && (id === "r" || text?.toLowerCase() === "r")))
			) {
				this.triggerRefresh();
				return true;
			}
			if (nav === "enter" || getKeybindings().matchesId(id, "tui.input.submit")) {
				this.#submitSelectModels();
				return true;
			}
			return false;
		}

		const nav = listKeyId(id);
		if (nav === "escape" || getKeybindings().matchesId(id, "app.interrupt")) {
			this.#goBack();
			return true;
		}
		if (this.step === "api") {
			const count = this.apiChoices.length;
			if (nav === "up") {
				this.selectedIndex = (this.selectedIndex - 1 + count) % count;
				this.touch();
				return true;
			}
			if (nav === "down") {
				this.selectedIndex = (this.selectedIndex + 1) % count;
				this.touch();
				return true;
			}
			if (nav === "enter") {
				const picked = this.apiChoices[this.selectedIndex];
				if (picked) {
					this.api = picked.value;
					this.#goToStep("baseUrl");
				}
				return true;
			}
			return true;
		}

		if (this.step === "confirm") {
			if (nav === "enter") {
				void this.#submitFinal();
				return true;
			}
		}
		return true;
	}

	editField(edit: TextEdit): void {
		if (!this.isInputStep) return;
		this.field = applyLineEdit(this.field, edit, this.isSecretInput) ?? this.field;
		this.validationError = null;
		this.touch();
	}

	editSearchField(edit: TextEdit): void {
		if (this.step !== "selectModels") return;
		const next = applyLineEdit(this.searchField, edit, false);
		if (!next) return;
		this.searchField = next;
		this.modelSelectedIndex = 0;
		this.touch();
	}

	paste(text: string): void {
		const clean = replaceTabs(text.replace(/\r?\n/g, ""));
		if (this.isInputStep) {
			const at = this.isSecretInput
				? Array.from(this.field.text).slice(0, this.field.cursor).join("").length
				: this.field.cursor;
			this.field = {
				text: `${this.field.text.slice(0, at)}${clean}${this.field.text.slice(at)}`,
				cursor: this.field.cursor + (this.isSecretInput ? Array.from(clean).length : clean.length),
			};
			this.validationError = null;
			this.touch();
			return;
		}
		if (this.step === "selectModels") {
			this.searchField = {
				text: `${this.searchField.text.slice(0, this.searchField.cursor)}${clean}${this.searchField.text.slice(this.searchField.cursor)}`,
				cursor: this.searchField.cursor + clean.length,
			};
			this.modelSelectedIndex = 0;
			this.touch();
		}
	}

	action(act: string): void {
		if (this.saving) return;
		switch (act) {
			case "cancel":
				this.cancel();
				return;
			case "back":
				this.#goBack();
				return;
			case "refresh":
				if (this.step === "selectModels" || this.step === "fetching") {
					this.triggerRefresh();
				}
				return;
			case "next":
				if (this.isInputStep) {
					this.#submitInput();
				} else if (this.step === "api") {
					const picked = this.apiChoices[this.selectedIndex];
					if (picked) {
						this.api = picked.value;
						this.#goToStep("baseUrl");
					}
				} else if (this.step === "fetching" && this.fetchError) {
					this.triggerRefresh();
				} else if (this.step === "selectModels") {
					this.#submitSelectModels();
				} else if (this.step === "confirm") {
					void this.#submitFinal();
				}
				return;
		}
	}

	pick(leaf: string, item: string, activate: boolean): void {
		if (this.saving) return;
		const index = Number(item);
		if (!Number.isInteger(index) || index < 0) return;

		if (this.step === "selectModels" && leaf === "choices-selectModels") {
			const items = this.getFilteredDiscoveredModels();
			const target = items[index];
			if (!target) return;
			this.modelSelectedIndex = index;
			if (activate) {
				if (this.selectedModelIds.has(target.id)) {
					this.selectedModelIds.delete(target.id);
				} else {
					this.selectedModelIds.add(target.id);
				}
				this.validationError = null;
			}
			this.touch();
			return;
		}

		if (this.step === "api" && leaf === "choices-api") {
			const picked = this.apiChoices[index];
			if (!picked) return;
			this.selectedIndex = index;
			if (activate) {
				this.api = picked.value;
				this.#goToStep("baseUrl");
			} else {
				this.touch();
			}
		}
	}

	triggerRefresh(): void {
		this.#fetchAbort?.abort();
		this.step = "fetching";
		this.fetchError = null;
		this.validationError = null;
		this.touch();
		void this.#runFetchModels();
	}

	#submitInput(): void {
		const raw = this.field.text;
		const trimmed = raw.trim();
		if (this.step === "providerId") {
			if (!trimmed) {
				this.validationError = this.t("Provider ID is required.", "提供商标识不能为空。");
				this.touch();
				return;
			}
			if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]*$/.test(trimmed)) {
				this.validationError = this.t(
					"ID must start with alphanumeric and contain only letters, numbers, '.', '-', '_'.",
					"标识必须以字母或数字开头，且仅包含字母、数字、点、减号或下划线。",
				);
				this.touch();
				return;
			}
			if (this.#deps.existingProviderIds) {
				const lower = trimmed.toLowerCase();
				if (this.#deps.existingProviderIds.some(existing => existing.toLowerCase() === lower)) {
					this.validationError = this.t(`Provider "${trimmed}" already exists.`, `提供商 "${trimmed}" 已存在。`);
					this.touch();
					return;
				}
			}
			const customError = this.#deps.validateProviderId?.(trimmed);
			if (customError) {
				this.validationError = customError;
				this.touch();
				return;
			}
			this.providerId = trimmed;
			this.#goToStep("api");
			return;
		}

		if (this.step === "baseUrl") {
			if (!trimmed) {
				this.validationError = this.t("Base URL is required.", "基础端点地址不能为空。");
				this.touch();
				return;
			}
			if (!trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
				this.validationError = this.t(
					"URL must start with http:// or https://.",
					"URL 必须以 http:// 或 https:// 开头。",
				);
				this.touch();
				return;
			}
			try {
				new URL(trimmed);
			} catch {
				this.validationError = this.t("Invalid URL format.", "无效的 URL 格式。");
				this.touch();
				return;
			}
			this.baseUrl = trimmed;
			this.#goToStep("apiKey");
			return;
		}

		if (this.step === "apiKey") {
			this.apiKey = trimmed;
			this.triggerRefresh();
		}
	}

	#submitSelectModels(): void {
		if (!this.isManageMode && this.selectedModelIds.size === 0) {
			this.validationError = this.t("Please select at least one model.", "请至少选择一个模型。");
			this.touch();
			return;
		}
		this.validationError = null;
		this.step = "confirm";
		this.touch();
	}

	#goBack(): void {
		this.#fetchAbort?.abort();
		this.validationError = null;
		switch (this.step) {
			case "providerId":
				this.cancel();
				break;
			case "api":
				this.#goToStep("providerId");
				break;
			case "baseUrl":
				this.#goToStep("api");
				break;
			case "apiKey":
				this.#goToStep("baseUrl");
				break;
			case "fetching":
				this.fetchError = null;
				if (this.isManageMode) {
					this.step = "selectModels";
					this.touch();
				} else {
					this.#goToStep("apiKey");
				}
				break;
			case "selectModels":
				if (this.isManageMode) {
					this.cancel();
				} else {
					this.#goToStep("apiKey");
				}
				break;
			case "confirm":
				this.step = "selectModels";
				this.touch();
				break;
		}
	}

	async #runFetchModels(): Promise<void> {
		this.#fetchAbort?.abort();
		const controller = new AbortController();
		this.#fetchAbort = controller;
		const generation = ++this.#fetchGeneration;

		try {
			const models = await this.#deps.fetchModels({
				baseUrl: this.baseUrl,
				api: this.api,
				apiKey: this.apiKey || undefined,
				signal: controller.signal,
			});

			if (
				this.#disposed ||
				controller.signal.aborted ||
				this.#fetchAbort !== controller ||
				this.#fetchGeneration !== generation ||
				this.step !== "fetching"
			) {
				return;
			}

			if (this.isManageMode) {
				const initialIds = new Set(this.initialManagedModels.keys());
				const endpointMap = new Map(models.map(m => [m.id, m]));
				const merged: CustomWizardModel[] = [];

				for (const [id, initial] of this.initialManagedModels) {
					const endpoint = endpointMap.get(id);
					merged.push(endpoint ? mergeModelMetadata(initial, endpoint) : initial);
				}
				for (const endpoint of models) {
					if (!initialIds.has(endpoint.id)) merged.push(endpoint);
				}
				const seenIds = new Set(merged.map(m => m.id));
				for (const prev of this.discoveredModels) {
					if (!seenIds.has(prev.id)) {
						merged.push(prev);
						seenIds.add(prev.id);
					}
				}
				this.discoveredModels = merged;
			} else {
				this.discoveredModels = models;
				this.selectedModelIds = new Set(models.map(m => m.id));
			}
			this.#goToStep("selectModels");
		} catch (error) {
			if (
				this.#disposed ||
				controller.signal.aborted ||
				this.#fetchAbort !== controller ||
				this.#fetchGeneration !== generation ||
				this.step !== "fetching"
			) {
				return;
			}
			this.fetchError = error instanceof Error ? error.message : String(error);
			this.touch();
		} finally {
			if (this.#fetchAbort === controller) {
				this.#fetchAbort = null;
			}
		}
	}

	async #submitFinal(): Promise<void> {
		if (this.saving) return;
		this.saving = true;
		this.touch();

		const selectedModels = this.discoveredModels.filter(m => this.selectedModelIds.has(m.id));
		try {
			await this.#callbacks.onComplete({
				providerId: this.providerId,
				api: this.api,
				baseUrl: this.baseUrl,
				apiKey: this.apiKey || undefined,
				models: selectedModels.map(m => ({
					id: m.id,
					name: m.name,
					contextWindow: m.contextWindow,
					maxTokens: m.maxTokens,
					input: m.input,
					reasoning: m.reasoning,
				})),
			});
		} catch (error) {
			this.saving = false;
			this.validationError = error instanceof Error ? error.message : String(error);
			this.touch();
		}
	}
}

function applyLineEdit(line: LineFieldState, edit: TextEdit, secret: boolean): LineFieldState | undefined {
	if (secret) {
		const chars = Array.from(line.text);
		if (edit.len !== chars.length) return undefined;
		chars.splice(edit.from, edit.to - edit.from, ...Array.from(edit.text));
		return { text: chars.join(""), cursor: edit.cursor };
	}
	if (edit.len !== line.text.length) return undefined;
	return {
		text: `${line.text.slice(0, edit.from)}${edit.text}${line.text.slice(edit.to)}`,
		cursor: edit.cursor,
	};
}
