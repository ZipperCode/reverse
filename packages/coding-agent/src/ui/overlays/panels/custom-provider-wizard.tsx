/** @jsxImportSource @reverse/tui */
/**
 * Custom Provider Add/Manage Wizard JSX View.
 * Renders the multi-step wizard inside a centered overlay sheet using {@link CustomProviderWizardModel}.
 */
import { computed, type JSXNode, type UiNode, untrack } from "@reverse/tui";
import { actionKeyId } from "../../keys/hints";
import { findNode } from "../../node-tree";
import "../../styles/panels/custom-provider-wizard";
import { ActionButton, feedField } from "./common";
import { type CustomProviderWizardModel, formatModelMetadata } from "./custom-provider-wizard-model";

export function CustomProviderWizard(props: { readonly model: CustomProviderWizardModel }): JSXNode {
	const model = props.model;
	const rev = model.rev;
	const stepSignal = computed(() => {
		rev();
		return model.step;
	});

	const head = (): JSXNode => {
		const t = model.t;
		let stepTitle = "";
		let lead = "";
		let optional = false;

		switch (model.step) {
			case "providerId":
				stepTitle = t("Step 1: Provider ID", "第 1 步：提供商标识");
				lead = t("Provider ID:", "提供商标识 (Provider ID)：");
				break;
			case "api":
				stepTitle = t("Step 2: API Protocol", "第 2 步：选择 API 协议");
				break;
			case "baseUrl":
				stepTitle = t("Step 3: Base URL", "第 3 步：端点地址");
				lead = t("API Base URL:", "API 基础端点地址 (Base URL)：");
				break;
			case "apiKey":
				stepTitle = t("Step 4: API Key", "第 4 步：API 密钥");
				lead = t("API Key (optional):", "API 密钥（可选）：");
				optional = true;
				break;
			case "fetching":
				stepTitle = model.fetchError
					? t("Model Discovery Failed", "获取模型列表失败")
					: t("Fetching Models", "正在获取模型");
				break;
			case "selectModels":
				stepTitle = model.isManageMode
					? t("Manage Models", "管理模型")
					: t("Step 5: Select Models", "第 5 步：选择模型");
				break;
			case "confirm":
				stepTitle = model.isManageMode
					? t("Confirm Model Changes", "确认模型变更")
					: t("Confirm Configuration", "确认配置");
				break;
		}

		return (
			<col key="head" role="reverse.customProvider.head" gap="xs">
				<row gap="sm" align="center">
					<text role="reverse.customProvider.title" wrap="word" text={stepTitle} />
					{optional && <text role="reverse.customProvider.tag" text={t("Optional", "可选")} />}
				</row>
				{lead && <text role="reverse.customProvider.lead" wrap="word" text={lead} />}
			</col>
		);
	};

	const body = (): JSXNode[] => {
		const t = model.t;
		if (model.isInputStep) {
			const placeholder =
				model.step === "providerId"
					? t("e.g. my-gateway, deepseek, local-vllm", "例如 my-gateway, deepseek, local-vllm")
					: model.step === "baseUrl"
						? `e.g. ${model.api === "anthropic-messages" ? "https://api.anthropic.com/v1" : "https://api.openai.com/v1"}`
						: undefined;
			const hint =
				model.step === "providerId"
					? t(
							"Letters, numbers, '.', '-', '_'. Enter to proceed, Esc to cancel.",
							"字母、数字、点、减号或下划线。Enter 下一步，Esc 取消。",
						)
					: model.step === "baseUrl"
						? t(
								"Must start with http:// or https://. Enter to proceed, Esc to go back.",
								"必须以 http:// 或 https:// 开头。Enter 下一步，Esc 返回。",
							)
						: t(
								"Optional. Leave blank for keyless local endpoints (Ollama/vLLM). Secret is stored in SQLite agent.db, not models.yml.",
								"可选。留空即为免密端点 (Ollama/vLLM)。密钥将安全存储于 SQLite 凭证库，不会写入 models.yml 明文。",
							);
			return [
				<col
					key="field"
					role="reverse.customProvider.field"
					gap="xs"
					tone={model.validationError ? "error" : undefined}
				>
					<input
						prompt="> "
						text={() => (
							rev(),
							model.isSecretInput ? "•".repeat(Array.from(model.field.text).length) : model.field.text
						)}
						cursor={() => (rev(), model.field.cursor)}
						placeholder={placeholder}
						sendable={false}
					/>
					{model.validationError ? (
						<text role="reverse.customProvider.error" tone="error" wrap="word" text={model.validationError} />
					) : (
						<text role="reverse.customProvider.note" wrap="word" text={hint} />
					)}
				</col>,
			];
		}

		if (model.step === "fetching") {
			if (model.fetchError) {
				const retryHint = model.isManageMode
					? t("[Enter / R] Retry  [Esc] Back to model list", "[Enter / R] 重试  [Esc] 返回模型列表")
					: t("[Enter / R] Retry  [Esc] Back to edit API Key", "[Enter / R] 重试  [Esc] 返回修改密钥与端点");
				return [
					<text
						key="error"
						role="reverse.customProvider.error"
						tone="error"
						wrap="word"
						text={model.fetchError}
					/>,
					<text key="retry" tone="muted" wrap="word" text={retryHint} />,
				];
			}
			return [
				<row key="loading" gap="sm" align="center">
					<spinner style="dots" tone="accent" />
					<text text={t("Discovering available models from endpoint…", "正在从端点探测获取可用模型列表…")} />
				</row>,
			];
		}

		if (model.step === "selectModels") {
			const countHint = model.isManageMode
				? t(
						`[${model.selectedModelIds.size}/${model.discoveredModels.length} selected] [Space] Toggle · [R / Ctrl+R] Refresh · [Enter] Continue · [Esc] Cancel`,
						`[已选 ${model.selectedModelIds.size}/${model.discoveredModels.length}] [空格] 勾选/取消 · [R / Ctrl+R] 刷新 · [Enter] 继续 · [Esc] 取消`,
					)
				: t(
						`[${model.selectedModelIds.size}/${model.discoveredModels.length} selected] [Space] Toggle · [Enter] Continue · [Esc] Back`,
						`[已选 ${model.selectedModelIds.size}/${model.discoveredModels.length}] [空格] 勾选/取消 · [Enter] 继续 · [Esc] 返回`,
					);
			return [
				<col key="search-input" role="reverse.customProvider.search" gap="xs">
					<input
						prompt={t("Search models: ", "搜索模型: ")}
						text={() => (rev(), model.searchField.text)}
						cursor={() => (rev(), model.searchField.cursor)}
						placeholder={t("Search models…", "搜索模型…")}
						sendable={false}
					/>
				</col>,
				<text key="help" role="reverse.customProvider.help" wrap="word" text={countHint} />,
				model.validationError && (
					<text
						key="error"
						role="reverse.customProvider.error"
						tone="error"
						wrap="word"
						text={model.validationError}
					/>
				),
			];
		}

		if (model.step === "confirm") {
			const authLabel = model.isManageMode
				? t("Unchanged (existing credentials)", "保持现有凭证")
				: model.apiKey
					? t("[Configured (securely stored in agent.db)]", "[已提供（安全存储于本地 SQLite 凭据库）]")
					: t("[Keyless / None]", "[免密 / 无密钥]");
			const selectedModels = model.discoveredModels.filter(m => model.selectedModelIds.has(m.id));
			const items = [
				{ k: t("Provider ID", "提供商标识"), v: model.providerId },
				{ k: t("API Protocol", "API 协议"), v: model.api },
				{ k: t("Base URL", "端点地址"), v: model.baseUrl },
				{ k: t("API Key", "API 密钥"), v: authLabel },
			];
			return [
				<kv key="summary" items={items} />,
				<col key="models" gap="xs">
					<text
						role="reverse.customProvider.summaryTitle"
						text={
							model.isManageMode
								? t(
										`Final Configured Models (${selectedModels.length}):`,
										`最终保留模型 (${selectedModels.length})：`,
									)
								: t(`Selected Models (${selectedModels.length}):`, `所选模型 (${selectedModels.length})：`)
						}
					/>
					{selectedModels.map(m => {
						const nameStr = m.name && m.name !== m.id ? ` (${m.name})` : "";
						return <text key={m.id} wrap="word" text={`• ${m.id}${nameStr} - ${formatModelMetadata(m, t)}`} />;
					})}
				</col>,
				model.validationError && (
					<text
						key="error"
						role="reverse.customProvider.error"
						tone="error"
						wrap="word"
						text={model.validationError}
					/>
				),
			];
		}

		return [];
	};

	const choices = (): JSXNode | undefined => {
		const t = model.t;
		if (model.step === "api") {
			return (
				<list
					key="choices-api"
					role="reverse.customProvider.choices"
					selected={() => (rev(), String(model.selectedIndex))}
				>
					{model.apiChoices.map((choice, index) => (
						<item key={String(index)} label={choice.label} detail={choice.description} />
					))}
				</list>
			);
		}
		if (model.step === "selectModels") {
			const filtered = model.getFilteredDiscoveredModels();
			return (
				<list
					key="choices-selectModels"
					role="reverse.customProvider.choices"
					selected={() => (rev(), String(model.modelSelectedIndex))}
				>
					{filtered.map((m, index) => (
						<item
							key={String(index)}
							label={`${model.selectedModelIds.has(m.id) ? "[x] " : "[ ] "}${m.id}${m.name && m.name !== m.id ? ` (${m.name})` : ""}`}
							detail={formatModelMetadata(m, t)}
						/>
					))}
				</list>
			);
		}
		return undefined;
	};

	const actions = (): JSXNode => {
		const t = model.t;
		const isFirst = model.step === "providerId" || (model.isManageMode && model.step === "selectModels");
		const cancelKey = actionKeyId("app.interrupt", "escape");
		const nextLabel =
			model.step === "confirm"
				? model.isManageMode
					? t("Save Changes", "保存修改")
					: t("Save Provider", "确认保存提供商")
				: model.step === "fetching"
					? model.fetchError
						? t("Retry", "重试")
						: undefined
					: t("Continue", "继续");
		return (
			<row key="actions" role="omp.actions" gap="sm" align="center">
				<ActionButton id="cancel" label={t("Cancel", "取消")} keys={[isFirst ? cancelKey : "ctrl+c"]} />
				<spacer grow={1} />
				{!isFirst && <ActionButton id="back" label={t("Back", "返回")} keys={[cancelKey]} />}
				{model.isManageMode && model.step === "selectModels" && (
					<ActionButton id="refresh" label={t("Refresh", "刷新")} keys={["r"]} />
				)}
				{nextLabel && (
					<ActionButton
						id="next"
						label={nextLabel}
						keys={[actionKeyId(model.isInputStep ? "tui.input.submit" : "tui.select.confirm", "enter")]}
						tone="accent"
					/>
				)}
			</row>
		);
	};

	const fieldNode = (): UiNode | undefined =>
		untrack(() => model.isInputStep || model.step === "selectModels")
			? findNode(root, node => node.kind === "input")
			: undefined;

	const root = (
		<col
			term={() => ({ role: "reverse.customProviderWizard", wizard: model, rev: rev() })}
			onKey={key => {
				if (model.key(key.id, key.text)) return true;
				const field = fieldNode();
				if (field) {
					feedField(field, { key }, edit => {
						if (model.isInputStep) model.editField(edit);
						else model.editSearchField(edit);
					});
				}
				return true;
			}}
			onPaste={paste => {
				model.paste(paste.text);
				return true;
			}}
			onEvent={event => {
				const leaf = event.key.slice(event.key.lastIndexOf("/") + 1);
				if (event.type === "action") model.action(event.act);
				else if (event.type === "select" || event.type === "activate")
					model.pick(leaf, event.item, event.type === "activate");
				else if (event.type === "edit") {
					if (model.isInputStep) model.editField(event);
					else model.editSearchField(event);
				}
			}}
		>
			<overlay
				key="sheet"
				role={model.isManageMode ? "reverse.overlay.customProviderManage" : "reverse.overlay.customProviderAdd"}
				head={model.title}
				anchor="center"
				size="md"
				modal
			>
				{() => {
					stepSignal();
					return (
						<col gap="lg">
							{head()}
							{body()}
							{choices()}
							{actions()}
						</col>
					);
				}}
			</overlay>
		</col>
	) as UiNode;

	return root;
}
