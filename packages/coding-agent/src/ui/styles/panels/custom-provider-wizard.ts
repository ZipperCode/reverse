/**
 * Terminal painter for CustomProviderWizardModel.
 * Renders the active wizard step inside a bordered box with live input, choice lists, and summary views.
 */
import { type Block, defineRolePainter } from "@reverse/tui/term/paint";
import { inputLine } from "@reverse/tui/term/painters/prefs";
import { wrap } from "@reverse/tui/text/width";
import type { Theme } from "@reverse/tui/theme/contract";
import {
	type CustomProviderWizardModel,
	formatModelMetadata,
} from "../../overlays/panels/custom-provider-wizard-model";
import { hangingWrap } from "../tools/frame";
import { bindingGlyph, boxRows, selectNavGlyphs, termOf } from "./common";

export function renderCustomProviderWizardParts(
	model: CustomProviderWizardModel,
	theme: Theme,
	width: number,
): string[][] {
	const t = model.t;
	const parts: string[][] = [];

	const renderInput = (stepTitle: string, lead: string, hint: string, placeholder?: string) => {
		parts.push([theme.style("strong accent", stepTitle)]);
		const field: string[] = [...wrap(lead, width)];
		if (placeholder) field.push(...wrap(theme.fg("muted", placeholder), width));
		const value = model.isSecretInput ? "•".repeat(Array.from(model.field.text).length) : model.field.text;
		field.push("", inputLine(value, model.field.cursor, width));
		if (model.validationError) {
			field.push("", ...wrap(theme.fg("error", `✗ ${model.validationError}`), width));
		}
		field.push("", ...wrap(theme.fg("dim", hint), width));
		parts.push(field);
	};

	switch (model.step) {
		case "providerId":
			renderInput(
				t("Step 1: Provider ID", "第 1 步：提供商标识"),
				t("Provider ID:", "提供商标识 (Provider ID)："),
				t(
					"Letters, numbers, '.', '-', '_'. Enter to proceed, Esc to cancel.",
					"字母、数字、点、减号或下划线。Enter 下一步，Esc 取消。",
				),
				t("e.g. my-gateway, deepseek, local-vllm", "例如 my-gateway, deepseek, local-vllm"),
			);
			break;
		case "api": {
			parts.push([theme.style("strong accent", t("Step 2: API Protocol", "第 2 步：选择 API 协议"))]);
			const list = model.apiChoices.flatMap((choice, index) => {
				if (index === model.selectedIndex) {
					return hangingWrap(
						theme.fg("accent", `${theme.symbols.symbol("nav.cursor")} `),
						"  ",
						theme.fg("accent", choice.label),
						width,
					);
				}
				const rows = hangingWrap("  ", "  ", choice.label, width);
				rows.push(...hangingWrap("    ", "    ", theme.fg("dim", choice.description), width));
				return rows;
			});
			parts.push(list);
			parts.push(
				wrap(
					theme.fg(
						"muted",
						`[${selectNavGlyphs()} · ${bindingGlyph("tui.select.confirm", "enter")} · ${bindingGlyph("tui.select.cancel", "escape")}]`,
					),
					width,
				),
			);
			break;
		}
		case "baseUrl": {
			const example =
				model.api === "anthropic-messages" ? "https://api.anthropic.com/v1" : "https://api.openai.com/v1";
			renderInput(
				t("Step 3: Base URL", "第 3 步：端点地址"),
				t("API Base URL:", "API 基础端点地址 (Base URL)："),
				t(
					"Must start with http:// or https://. Enter to proceed, Esc to go back.",
					"必须以 http:// 或 https:// 开头。Enter 下一步，Esc 返回。",
				),
				`e.g. ${example}`,
			);
			break;
		}
		case "apiKey":
			renderInput(
				t("Step 4: API Key", "第 4 步：API 密钥"),
				t("API Key (optional):", "API 密钥（可选）："),
				t(
					"Optional. Leave blank for keyless local endpoints (Ollama/vLLM). Secret is stored in SQLite agent.db, not models.yml.",
					"可选。留空即为免密端点 (Ollama/vLLM)。密钥将安全存储于 SQLite 凭证库，不会写入 models.yml 明文。",
				),
			);
			break;
		case "fetching":
			if (model.fetchError) {
				parts.push([theme.style("strong error", t("Model Discovery Failed", "获取模型列表失败"))]);
				parts.push(wrap(theme.fg("error", `✗ ${model.fetchError}`), width));
				parts.push(
					wrap(
						theme.fg(
							"dim",
							model.isManageMode
								? t("[Enter / R] Retry  [Esc] Back to model list", "[Enter / R] 重试  [Esc] 返回模型列表")
								: t(
										"[Enter / R] Retry  [Esc] Back to edit API Key",
										"[Enter / R] 重试  [Esc] 返回修改密钥与端点",
									),
						),
						width,
					),
				);
			} else {
				parts.push([theme.style("strong accent", t("Fetching Models", "正在获取模型"))]);
				parts.push(
					wrap(
						theme.fg(
							"accent",
							t("Discovering available models from endpoint…", "正在从端点探测获取可用模型列表…"),
						),
						width,
					),
				);
				parts.push(wrap(theme.fg("dim", t("Press Esc to cancel.", "按 Esc 可取消返回。")), width));
			}
			break;
		case "selectModels": {
			const stepHeading = model.isManageMode
				? t("Manage Models", "管理模型")
				: t("Step 5: Select Models", "第 5 步：选择模型");
			parts.push([theme.style("strong accent", stepHeading)]);
			parts.push([
				...wrap(theme.fg("muted", t("Search models: ", "搜索模型: ")), width),
				inputLine(model.searchField.text, model.searchField.cursor, width),
			]);
			const items = model.getFilteredDiscoveredModels();
			if (items.length === 0) {
				parts.push(wrap(theme.fg("muted", t("No matching models found.", "未找到匹配的模型。")), width));
			} else {
				const visibleCount = Math.min(items.length, 8);
				const start = Math.max(
					0,
					Math.min(model.modelSelectedIndex - Math.floor(visibleCount / 2), items.length - visibleCount),
				);
				const end = Math.min(items.length, start + visibleCount);
				const rows: string[] = [];
				for (let i = start; i < end; i++) {
					const m = items[i]!;
					const isCursor = i === model.modelSelectedIndex;
					const isChecked = model.selectedModelIds.has(m.id);
					const prefix = isCursor ? theme.fg("accent", `${theme.symbols.symbol("nav.cursor")} `) : "  ";
					const mark = theme.fg(isChecked ? "success" : "dim", isChecked ? "[x] " : "[ ] ");
					const nameStr = m.name && m.name !== m.id ? ` (${m.name})` : "";
					const label = isCursor ? theme.style("strong accent", `${m.id}${nameStr}`) : `${m.id}${nameStr}`;
					const meta = theme.fg("dim", ` · ${formatModelMetadata(m, t)}`);
					rows.push(...wrap(`${prefix}${mark}${label}${meta}`, width));
				}
				if (items.length > visibleCount) {
					rows.push(
						...wrap(
							theme.fg(
								"dim",
								t(
									`(${model.modelSelectedIndex + 1}/${items.length} models, use ↑/↓ to scroll)`,
									`(${model.modelSelectedIndex + 1}/${items.length} 个模型，使用 ↑/↓ 滚动)`,
								),
							),
							width,
						),
					);
				}
				parts.push(rows);
			}
			if (model.validationError) {
				parts.push(wrap(theme.fg("error", `✗ ${model.validationError}`), width));
			}
			const countHint = model.isManageMode
				? t(
						`[${model.selectedModelIds.size}/${model.discoveredModels.length} selected] [Space] Toggle · [R / Ctrl+R] Refresh · [Enter] Continue · [Esc] Cancel`,
						`[已选 ${model.selectedModelIds.size}/${model.discoveredModels.length}] [空格] 勾选/取消 · [R / Ctrl+R] 刷新 · [Enter] 继续 · [Esc] 取消`,
					)
				: t(
						`[${model.selectedModelIds.size}/${model.discoveredModels.length} selected] [Space] Toggle · [Enter] Continue · [Esc] Back`,
						`[已选 ${model.selectedModelIds.size}/${model.discoveredModels.length}] [空格] 勾选/取消 · [Enter] 继续 · [Esc] 返回`,
					);
			parts.push(wrap(theme.fg("muted", countHint), width));
			break;
		}
		case "confirm": {
			const confirmTitle = model.isManageMode
				? t("Confirm Model Changes", "确认模型变更")
				: t("Confirm Configuration", "确认配置");
			parts.push([theme.style("strong accent", confirmTitle)]);
			const authLabel = model.isManageMode
				? t("Unchanged (existing credentials)", "保持现有凭证")
				: model.apiKey
					? t("[Configured (securely stored in agent.db)]", "[已提供（安全存储于本地 SQLite 凭据库）]")
					: t("[Keyless / None]", "[免密 / 无密钥]");
			const selectedModels = model.discoveredModels.filter(m => model.selectedModelIds.has(m.id));
			const summaryRows = [
				...wrap(`${t("Provider ID:", "提供商标识:")} ${theme.fg("accent", model.providerId)}`, width),
				...wrap(`${t("API Protocol:", "API 协议:")} ${model.api}`, width),
				...wrap(`${t("Base URL:", "端点地址:")} ${model.baseUrl}`, width),
				...wrap(`${t("API Key:", "API 密钥:")} ${authLabel}`, width),
				"",
				...wrap(
					theme.style(
						"strong",
						model.isManageMode
							? t(
									`Final Configured Models (${selectedModels.length}):`,
									`最终保留模型 (${selectedModels.length})：`,
								)
							: t(`Selected Models (${selectedModels.length}):`, `所选模型 (${selectedModels.length})：`),
					),
					width,
				),
				...selectedModels.flatMap(m => {
					const nameStr = m.name && m.name !== m.id ? ` (${m.name})` : "";
					return wrap(
						`  • ${theme.fg("accent", m.id)}${nameStr} - ${theme.fg("dim", formatModelMetadata(m, t))}`,
						width,
					);
				}),
			];
			if (model.validationError) {
				summaryRows.push("", ...wrap(theme.fg("error", `✗ ${model.validationError}`), width));
			}
			parts.push(summaryRows);
			const saveText = model.isManageMode ? t("Save Changes", "保存修改") : t("Save Provider", "确认保存提供商");
			parts.push(
				wrap(
					theme.fg(
						"muted",
						`[${bindingGlyph("tui.select.confirm", "enter")} ${saveText} · ${bindingGlyph("tui.select.cancel", "escape")} ${t("Back", "返回")}]`,
					),
					width,
				),
			);
			break;
		}
	}
	return parts;
}

defineRolePainter("col", "reverse.customProviderWizard", (node, cx): Block => {
	const model = termOf<{ wizard: CustomProviderWizardModel }>(node).wizard;
	if (!model || cx.width <= 0) return { rows: [] };
	model.rev();
	const inner = Math.max(1, cx.width - 4);
	const content: string[] = [""];
	renderCustomProviderWizardParts(model, cx.theme, inner)
		.filter(part => part.length > 0)
		.forEach((part, index) => {
			if (index > 0) content.push("");
			content.push(...part);
		});
	content.push("");
	return { rows: boxRows(cx.theme, model.title, content, cx.width) };
});
