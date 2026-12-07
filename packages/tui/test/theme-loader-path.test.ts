import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { getThemeByName, isLightTheme } from "@reverse/tui/theme";
import { customThemePath, getBuiltinThemes, loadTheme, loadThemeSync } from "@reverse/tui/theme/loader";
import { __resetDirsFromEnvForTests, getCustomThemesDir, removeWithRetries, setAgentDir } from "@reverse/utils";

const originalAgentDirEnv = process.env.PI_CODING_AGENT_DIR;
let tempAgentDir: string;

beforeEach(async () => {
	tempAgentDir = await fs.mkdtemp(path.join(os.tmpdir(), "reverse-theme-paths-"));
	setAgentDir(tempAgentDir);
});

afterEach(async () => {
	if (originalAgentDirEnv === undefined) delete process.env.PI_CODING_AGENT_DIR;
	else process.env.PI_CODING_AGENT_DIR = originalAgentDirEnv;
	__resetDirsFromEnvForTests();
	await removeWithRetries(tempAgentDir);
});

describe("custom theme path hardening", () => {
	it("loads a valid custom theme from the custom themes directory", async () => {
		const lightJson = structuredClone(getBuiltinThemes().light!);
		lightJson.name = "custom-light";
		await fs.mkdir(getCustomThemesDir(), { recursive: true });
		await Bun.write(path.join(getCustomThemesDir(), "custom-light.json"), JSON.stringify(lightJson));

		const asyncTheme = await loadTheme("custom-light");
		const syncTheme = loadThemeSync("custom-light");
		expect(asyncTheme.fg("accent", "x")).toBe(syncTheme.fg("accent", "x"));
		expect(await getThemeByName("custom-light")).toBeDefined();
		expect(isLightTheme("custom-light")).toBe(true);
	});

	it("does not load a file outside the themes directory through a path-like name", async () => {
		const lightJson = structuredClone(getBuiltinThemes().light!);
		await fs.mkdir(getCustomThemesDir(), { recursive: true });
		await Bun.write(path.join(getCustomThemesDir(), "..", "escape.json"), JSON.stringify(lightJson));

		expect(() => customThemePath("../escape")).toThrow("Theme not found: ../escape");
		expect(() => customThemePath("..\\escape")).toThrow("Theme not found: ..\\escape");
		await expect(loadTheme("../escape")).rejects.toThrow("Theme not found: ../escape");
		expect(() => loadThemeSync("../escape")).toThrow("Theme not found: ../escape");
		await expect(loadTheme("..\\escape")).rejects.toThrow("Theme not found: ..\\escape");
		expect(() => loadThemeSync("..\\escape")).toThrow("Theme not found: ..\\escape");
		await expect(getThemeByName("../escape")).resolves.toBeUndefined();
		expect(isLightTheme("../escape")).toBe(false);
	});

	it("refuses nested relative theme names containing path separators", async () => {
		const darkJson = structuredClone(getBuiltinThemes().dark!);
		const nestedDir = path.join(getCustomThemesDir(), "sub");
		await fs.mkdir(nestedDir, { recursive: true });
		await Bun.write(path.join(nestedDir, "nested.json"), JSON.stringify(darkJson));

		await expect(loadTheme("sub/nested")).rejects.toThrow("Theme not found: sub/nested");
		expect(() => loadThemeSync("sub\\nested")).toThrow("Theme not found: sub\\nested");
	});
});
