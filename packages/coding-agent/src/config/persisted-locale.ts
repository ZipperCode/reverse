import { isSettingsInitialized, Settings, settings } from "./settings";
import { cfgLanguage } from "../modes/settings";
import { resolveEffectiveLocale, setCachedConfiguredLocale, type SupportedLocale } from "@reverse/utils/i18n";
import { getProjectDir } from "@reverse/utils";

let cachedReadOnlySettings: Settings | undefined;

export function getCachedReadOnlySettings(): Settings | undefined {
	return cachedReadOnlySettings;
}
/**
 * Returns effective settings for reading locale without writing or opening storage.
 * If global Settings singleton is initialized, reuses it.
 * Otherwise loads canonical read-only settings using existing Settings.loadReadOnly().
 */
export async function loadEffectiveSettings(): Promise<Settings> {
	if (isSettingsInitialized()) {
		setCachedConfiguredLocale(cfgLanguage.get(Settings.instance));
		return Settings.instance;
	}
	if (!cachedReadOnlySettings) {
		let cwd: string;
		try {
			cwd = getProjectDir();
		} catch {
			cwd = process.cwd();
		}
		cachedReadOnlySettings = await Settings.loadReadOnly({ cwd });
	}
	setCachedConfiguredLocale(cfgLanguage.get(cachedReadOnlySettings));
	return cachedReadOnlySettings;
}

/**
 * Resolves the effective UI locale (REVERSE_LANG > persisted config > default "en").
 * Uses canonical Settings (or loadReadOnly()) to respect profile, project, and overlay layers.
 */
export function getEffectiveLocale(): SupportedLocale {
	const env = process.env.REVERSE_LANG;
	if (env && env.trim()) {
		return resolveEffectiveLocale(env);
	}
	if (isSettingsInitialized()) {
		const configured = cfgLanguage.get(settings);
		setCachedConfiguredLocale(configured);
		return resolveEffectiveLocale(configured);
	}
	if (cachedReadOnlySettings) {
		const configured = cfgLanguage.get(cachedReadOnlySettings);
		setCachedConfiguredLocale(configured);
		return resolveEffectiveLocale(configured);
	}
	return resolveEffectiveLocale();
}
