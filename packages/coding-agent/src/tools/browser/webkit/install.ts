import * as path from "node:path";
import { getWebKitHostPath, parseFlag } from "@reverse/utils";
import { hostExecutableAt, type ResolveWebKitKindOptions } from "./kind";

export const ENGINE_VERSION_FILE = "VERSION";

export interface InstallWebKitEngineOptions {
	fetchImpl?: typeof fetch;
}

export interface WebKitEngineInstall {
	engineDir: string;
	installed: boolean;
}

/**
 * Automatic ABKit download via Stencil's build service is excluded in reverse.
 * Returns null so browser launches use an already-installed local WebKit binary
 * (`browser.webkitPath` / `PI_BROWSER_WEBKIT_PATH`) or fall back to Chromium.
 */
export async function webKitEngineToInstall(
	options?: ResolveWebKitKindOptions | null,
	env: Record<string, string | undefined> = process.env,
	platform: NodeJS.Platform = process.platform,
): Promise<WebKitEngineInstall | null> {
	if (!parseFlag(env.PI_BROWSER_WEBKIT, options?.settingEnabled ?? true)) return null;
	if (env.PI_BROWSER_WEBKIT_PATH?.trim() || options?.settingPath?.trim()) return null;
	const engineDir = path.dirname(getWebKitHostPath(platform));
	const installed = hostExecutableAt(engineDir, platform);
	return installed !== null ? null : null;
}

export async function installWebKitEngine(
	engineDir: string,
	_options: InstallWebKitEngineOptions = {},
): Promise<string> {
	const host = hostExecutableAt(engineDir, process.platform);
	if (host !== null) return host;
	throw new Error(
		"Automatic ABKit download is unavailable in reverse; configure browser.webkitPath or PI_BROWSER_WEBKIT_PATH",
	);
}
