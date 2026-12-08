import { afterEach, beforeAll, beforeEach, describe, expect, it } from "bun:test";
import { getSettingsForTab, type SettingDef, type SettingsHost } from "@reverse/coding-agent/config/settings-defs";
import { createRoot, type UiNode } from "@reverse/tui";
import { paintNode } from "@reverse/tui/term/paint";
import { corpusEnvironment } from "@reverse/tui/testing/corpus";
import { initTheme } from "../../src/ui/theme/service";
import { createSettingsHost } from "@reverse/coding-agent/config/settings-ui";
import { createPluginSettingsHost } from "@reverse/coding-agent/extensibility/plugins/settings-host";
import { lookup } from "@reverse/coding-agent/config/registry";
import { resetSettingsForTest, Settings } from "@reverse/coding-agent/config/settings";
import { getGroupLabel, getSettingsPage } from "../../src/ui/overlays/settings/pages";
import { SettingsWindow } from "../../src/ui/overlays/settings/settings";
import { SETTING_TRANSLATIONS_ZH_CN } from "../../src/i18n/zh-CN/settings";
import { sendInput } from "../ui/settings/harness";

const CJK = /[\u4e00-\u9fff]/;

async function initSettings(overrides: Record<string, unknown> = {}): Promise<void> {
	resetSettingsForTest();
	delete process.env.REVERSE_LANG;
	await Settings.init({ inMemory: true, overrides });
}

function settingDef(host: SettingsHost, tab: "appearance", path: string): SettingDef {
	const def = getSettingsForTab(host.entries, tab).find(candidate => candidate.path === path);
	if (!def) throw new Error(`missing setting def: ${path}`);
	return def;
}

beforeAll(async () => {
	await initTheme();
});

describe("settings i18n behavior", () => {
	let originalLang: string | undefined;

	beforeEach(async () => {
		originalLang = process.env.REVERSE_LANG;
		await initSettings();
	});

	afterEach(() => {
		if (originalLang === undefined) delete process.env.REVERSE_LANG;
		else process.env.REVERSE_LANG = originalLang;
		resetSettingsForTest();
	});

	it("defaults to English and keeps canonical metadata available for search", () => {
		const host = createSettingsHost();
		expect(host.locale).toBe("en");

		const def = settingDef(host, "appearance", "theme.dark");
		expect(def.label).toBe(def.canonicalLabel ?? "");
		expect(def.description).toBe(def.canonicalDescription ?? "");
		expect(def.groupLabel).toBe(def.group);
	});

	it("localizes labels, groups, options and tab leads when the language setting is zh-CN", async () => {
		await initSettings({ language: "zh-CN" });
		const host = createSettingsHost();
		expect(host.locale).toBe("zh-CN");

		const def = settingDef(host, "appearance", "theme.dark");
		expect(def.label).not.toBe(def.canonicalLabel);
		expect(CJK.test(def.label)).toBe(true);
		expect(def.groupLabel).not.toBe(def.group);
		expect(CJK.test(def.groupLabel ?? "")).toBe(true);

		const options = settingDef(host, "appearance", "statusLine.preset");
		expect(options.type).toBe("submenu");
		if (options.type !== "submenu") throw new Error("expected submenu");
		const minimal = options.options.find(option => option.value === "minimal");
		expect(minimal?.value).toBe("minimal");
		expect(CJK.test(minimal?.label ?? "")).toBe(true);
		expect(CJK.test(minimal?.description ?? "")).toBe(true);

		expect(getSettingsPage("appearance", "zh-CN").label).not.toBe(getSettingsPage("appearance", "en").label);
		expect(CJK.test(getSettingsPage("appearance", "zh-CN").lead)).toBe(true);
	});

	it("localizes release-train settings without replacing their English metadata", async () => {
		await initSettings({ language: "zh-CN" });
		const host = createSettingsHost();
		for (const [tab, paths] of [
			["tasks", ["task.perCallModel", "task.perCallModelAllow", "title.refreshAfterPrompts"]],
			["providers", ["providers.openai-codex.daybreak"]],
		] as const) {
			const entries = getSettingsForTab(host.entries, tab);
			for (const path of paths) {
				const def = entries.find(candidate => candidate.path === path);
				expect(def).toBeDefined();
				if (!def) throw new Error(`missing setting def: ${path}`);
				expect(CJK.test(def.label)).toBe(true);
				expect(CJK.test(def.description ?? "")).toBe(true);
				expect(CJK.test(def.canonicalLabel ?? "")).toBe(false);
				if (def.type === "submenu") {
					for (const option of def.options) expect(CJK.test(option.label)).toBe(true);
				}
			}
		}
	});

	it("gives REVERSE_LANG precedence over the configured language and refreshes the host", async () => {
		await initSettings({ language: "zh-CN" });
		process.env.REVERSE_LANG = "en";
		const host = createSettingsHost();
		expect(host.locale).toBe("en");
		expect(settingDef(host, "appearance", "theme.dark").label).toBe(
			settingDef(host, "appearance", "theme.dark").canonicalLabel ?? "",
		);

		delete process.env.REVERSE_LANG;
		host.reload?.();
		expect(host.locale).toBe("zh-CN");
		expect(CJK.test(settingDef(host, "appearance", "theme.dark").label ?? "")).toBe(true);
	});

	it("falls back per field when a translation or option translation is absent", async () => {
		await initSettings({ language: "zh-CN" });
		const settingId = "theme.dark";
		const savedSetting = SETTING_TRANSLATIONS_ZH_CN[settingId];
		delete SETTING_TRANSLATIONS_ZH_CN[settingId];
		try {
			const host = createSettingsHost();
			const def = settingDef(host, "appearance", settingId);
			expect(def.label).toBe(def.canonicalLabel ?? "");
			expect(def.description).toBe(def.canonicalDescription ?? "");
		} finally {
			SETTING_TRANSLATIONS_ZH_CN[settingId] = savedSetting;
		}

		const optionSettingId = "symbolPreset";
		const savedOption = SETTING_TRANSLATIONS_ZH_CN[optionSettingId]?.options?.nerd;
		if (savedOption) delete SETTING_TRANSLATIONS_ZH_CN[optionSettingId]?.options?.nerd;
		try {
			const host = createSettingsHost();
			const def = settingDef(host, "appearance", optionSettingId);
			if (def.type !== "submenu") throw new Error("expected submenu");
			const nerd = def.options.find(option => option.value === "nerd");
			const english = lookup(optionSettingId)?.ui?.options;
			expect(nerd?.label).toBe(
				Array.isArray(english) ? english.find(option => option.value === "nerd")?.label : undefined,
			);
		} finally {
			if (savedOption) SETTING_TRANSLATIONS_ZH_CN[optionSettingId]!.options!.nerd = savedOption;
		}
	});

	it("finds a setting by its canonical English text through the real SettingsWindow under zh-CN", async () => {
		await initSettings({ language: "zh-CN" });
		const host = createSettingsHost();
		const def = settingDef(host, "appearance", "theme.dark");
		const env = corpusEnvironment("dark");
		const root = createRoot(
			() =>
				SettingsWindow({
					context: {
						availableThinkingLevels: [],
						availableThemes: ["dark", "light"],
						providers: [],
						settings: host,
						plugins: createPluginSettingsHost(process.cwd()),
					},
					callbacks: { onChange: () => {}, onCancel: () => {} },
				}) as UiNode,
		);
		const driven = { root, height: 40 };

		for (const ch of "terminal background") sendInput(env, driven, ch, 120);
		const rendered = paintNode(env, root, 120, 40).rows.join("\n");
		expect(rendered).not.toContain("No matching settings");
		expect(rendered).toContain(def.label);
	});

	it("falls back to canonical text for unknown groups", () => {
		expect(getGroupLabel("Unknown Group", "zh-CN")).toBe("Unknown Group");
	});

	it("re-renders live on language switch en -> zh-CN -> en and updates frame chrome", async () => {
		await initSettings();
		const host = createSettingsHost();
		const env = corpusEnvironment("dark");
		const root = createRoot(
			() =>
				SettingsWindow({
					context: {
						availableThinkingLevels: [],
						availableThemes: ["dark", "light"],
						providers: [],
						settings: host,
						plugins: createPluginSettingsHost(process.cwd()),
					},
					callbacks: { onChange: () => {}, onCancel: () => {} },
				}) as UiNode,
		);
		const driven = { root, height: 40 };

		// 1. Initial state: English chrome
		const initialFrame = paintNode(env, root, 120, 40).rows;
		expect(initialFrame[0]).toContain("Settings");
		expect(initialFrame[1]).toContain("Appearance");

		// 2. Search "language", open submenu, and toggle to zh-CN via input
		for (const ch of "language") sendInput(env, driven, ch, 120);
		sendInput(env, driven, "\x1b[B", 120); // wrap to Language row at top of search results
		sendInput(env, driven, "\r", 120); // open submenu
		sendInput(env, driven, "\x1b[B", 120); // move down to 简体中文
		sendInput(env, driven, "\r", 120); // submit selection

		// Assert SAME SettingsWindow instance rendered in Chinese and persisted in host
		const zhFrame = paintNode(env, root, 120, 40).rows;
		expect(zhFrame[0]).toContain("设置");
		expect(zhFrame[1]).toContain("外观");
		expect(host.get("language")).toBe("zh-CN");

		// 3. Toggle back to English on the SAME SettingsWindow instance
		sendInput(env, driven, "\r", 120); // open submenu again
		sendInput(env, driven, "\x1b[A", 120); // move up to English
		sendInput(env, driven, "\r", 120); // submit selection

		// Assert SAME SettingsWindow instance rendered in English and persisted in host
		const enFrame = paintNode(env, root, 120, 40).rows;
		expect(enFrame[0]).toContain("Settings");
		expect(enFrame[1]).toContain("Appearance");
		expect(host.get("language")).toBe("en");
	});
});
