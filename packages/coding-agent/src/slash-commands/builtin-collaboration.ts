import * as fs from "node:fs/promises";
import { clearSubmittedText } from "./helpers/draft";
import { errorMessage } from "@reverse/utils";
import { formatKeyHint } from "../ui/keys/hints";
import { settings } from "../config/settings";
import { parseExportArgs } from "../export/html/args";
import type { InteractiveModeContext } from "../modes/types";
import type { AgentSession } from "../session/agent-session";
import { extractLastCodeBlock, extractLastCommand, extractLastLink } from "../modes/view-model/overlays/copy-targets";
import { applyBrowserModeChange } from "../tools/browser";
import { sanitizeDisplayWarnings, shortenPath } from "../utils/render-utils";
import { openPath } from "../utils/open";
import { copyToClipboard } from "../utils/clipboard";
import { parseSubcommand, usage } from "./helpers/parse";
import { subcommands, thenClear } from "./helpers/spec-handlers";
import { formatDumpArchiveReport } from "../session/session-dump-format";
import type { SlashCommandSpec } from "./types";

import { cfgBrowserEnabled, cfgBrowserHeadless } from "../tools/browser/settings";
/** `/advisor`, bare/`toggle`/`on`/`off`: apply the switch and return the reply; `warn` receives config warnings. */
async function toggleAdvisor(
	verb: string,
	session: AgentSession,
	warn: (text: string) => Promise<void> | void,
): Promise<string> {
	if (verb === "off" || (verb !== "on" && session.isAdvisorEnabled())) {
		session.setAdvisorEnabled(false);
		return "Advisor disabled.";
	}
	let active: boolean;
	if (session.isAdvisorEnabled()) {
		active = session.setAdvisorEnabled(true);
	} else {
		const { warnings } = await session.reloadAdvisorConfigs();
		active = session.setAdvisorEnabled(true);
		if (warnings.length > 0) await warn(`WATCHDOG.yml: ${sanitizeDisplayWarnings(warnings).join("; ")}`);
	}
	return active ? "Advisor enabled." : "Advisor setting enabled, but no model is assigned to the 'advisor' role.";
}

const ADVISOR_TOGGLES = ["", "toggle", "on", "off"];
const ADVISOR_USAGE = "Usage: /advisor [on|off|status|dump [raw]|configure]";

/** Next `browser.headless` value for a `/browser` argument, or `undefined` for an unknown one. */
function nextBrowserHeadless(arg: string, current: boolean): boolean | undefined {
	if (!arg) return !current;
	if (arg === "headless" || arg === "hidden") return true;
	if (arg === "visible" || arg === "show" || arg === "headful") return false;
}

/** What `/copy <arg>` copies from the conversation, a "nothing to copy" message, or `undefined` for an unknown target. */
function copyTarget(arg: string, ctx: InteractiveModeContext): { text: string; status: string } | string | undefined {
	const messages = ctx.viewSession.messages;
	switch (arg) {
		case "code": {
			const block = extractLastCodeBlock(messages);
			return block ? { text: block.code, status: "Copied code block to clipboard" } : "No code block to copy.";
		}
		case "cmd":
		case "command": {
			const command = extractLastCommand(messages);
			if (!command) return "No command to copy.";
			return {
				text: command.code,
				status: `Copied ${command.kind === "bash" ? "bash command" : "eval code"} to clipboard`,
			};
		}
		case "link":
		case "url": {
			const link = extractLastLink(messages);
			return link ? { text: link.href, status: "Copied link to clipboard" } : "No link to copy.";
		}
	}
}

export const BUILTIN_COLLABORATION_SLASH_COMMANDS: ReadonlyArray<SlashCommandSpec> = [
	{
		name: "advisor",
		icon: "advisor",
		description: "Toggle the advisor (a second model that reviews each turn and injects notes)",
		acpDescription: "Toggle advisor",
		acpInputHint: "[on|off|status|dump [raw]|configure]",
		subcommands: subcommands({
			on: "Enable the advisor",
			off: "Disable the advisor",
			status: "Show advisor status",
			dump: ["Copy the advisor's transcript to clipboard", "[raw]"],
			configure: "Open the advisor configuration editor (TUI)",
		}),
		allowArgs: true,
		getTuiAutocompleteDescription: runtime => {
			const stats = runtime.ctx.session.getAdvisorStats();
			if (stats.active && stats.advisors.length > 1) return `Advisor: on (${stats.advisors.length} advisors)`;
			if (stats.active && stats.model) return `Advisor: on (${stats.model.provider}/${stats.model.id})`;
			if (stats.configured) return "Advisor: configured, no model";
			return "Advisor: off";
		},
		handle: async (command, runtime) => {
			const { session } = runtime;
			const { verb, rest } = parseSubcommand(command.args);
			if (ADVISOR_TOGGLES.includes(verb)) {
				await runtime.output(await toggleAdvisor(verb, session, text => runtime.output(text)));
			} else if (verb === "status") await runtime.output(session.formatAdvisorStatus());
			else if (verb === "dump") {
				const text = session.formatAdvisorHistoryAsText({ compact: rest.toLowerCase() !== "raw" });
				await runtime.output(text ?? "Advisor is not active for this session.");
			} else if (verb === "configure") {
				await runtime.output(
					"/advisor configure opens an interactive editor and is only available in the interactive TUI.",
				);
			} else return usage(ADVISOR_USAGE, runtime);
		},
		handleTui: thenClear(async (ctx, command) => {
			const { verb, rest } = parseSubcommand(command.args);
			if (ADVISOR_TOGGLES.includes(verb)) {
				ctx.showStatus(await toggleAdvisor(verb, ctx.session, text => ctx.showWarning(text)));
				ctx.statusLine.refresh();
			} else if (verb === "status") await ctx.handleAdvisorStatusCommand();
			else if (verb === "dump") ctx.handleAdvisorDumpCommand(rest.toLowerCase() === "raw");
			else if (verb === "configure") ctx.showAdvisorConfigure();
			else ctx.showStatus(ADVISOR_USAGE);
		}),
	},
	{
		name: "export",
		icon: "export",
		description: "Export session to HTML file",
		inlineHint: "[--themes] [path]",
		allowArgs: true,
		handle: async (command, runtime) => {
			try {
				const { outputPath, useUserThemes } = parseExportArgs(command.args);
				if (outputPath === "--copy" || outputPath === "clipboard" || outputPath === "copy") {
					return usage("Use /dump to copy the session to clipboard.", runtime);
				}
				const filePath = await runtime.session.exportToHtml(outputPath, useUserThemes);
				await runtime.output(`Session exported to: ${filePath}`);
			} catch (err) {
				return usage(`Failed to export session: ${errorMessage(err)}`, runtime);
			}
		},
		handleTui: thenClear((ctx, command) => ctx.handleExportCommand(command.text)),
	},
	{
		name: "trace",
		icon: "stats",
		description: "Open this session's trace in the stats dashboard",
		handle: async (_command, runtime) => {
			const sessionFile = runtime.session.sessionFile;
			if (!sessionFile) {
				await runtime.output("No session file yet — send a message first.");
				return;
			}
			try {
				// Lazy: the stats dashboard (server + sqlite) loads on demand only,
				// matching src/cli/stats-cli.ts, to keep CLI startup fast.
				const { formatStatsDashboardUrl, startServer } = await import("@reverse/stats");
				const { hostname, port } = await startServer();
				await runtime.output(
					`${formatStatsDashboardUrl(hostname, port)}/#/traces?s=${encodeURIComponent(sessionFile)}`,
				);
			} catch (err) {
				return usage(`Failed to open trace: ${errorMessage(err)}`, runtime);
			}
		},
		handleTui: thenClear(ctx => ctx.handleTraceCommand()),
	},
	{
		name: "dump",
		icon: "clipboard",
		description: "Copy session transcript to clipboard (and write LLM request JSON to tmp)",
		acpDescription: "Return full transcript as plain text, with LLM request JSON path",
		acpInputHint: "[all|anon]",
		subcommands: subcommands({
			all: "Write a zip with the main transcript, LLM request JSON, and one file per subagent",
			anon: "Write a zip of anonymized session JSONL (contents redacted, metadata kept) plus subagents",
		}),
		allowArgs: true,
		handle: async (command, runtime) => {
			const { session } = runtime;
			const { verb } = parseSubcommand(command.args);
			if (verb === "all" || verb === "anon") {
				const archive =
					verb === "all"
						? await session.dumpSessionArchiveToTmpDir()
						: await session.dumpAnonymizedArchiveToTmpDir();
				await runtime.output(archive ? formatDumpArchiveReport(archive).join("\n") : "No messages to dump yet.");
				return;
			}
			if (verb) return usage("Usage: /dump [all|anon]", runtime);
			const text = session.formatSessionAsText();
			if (!text) {
				await runtime.output("No messages to dump yet.");
				return;
			}
			// The sidecar is best-effort; the transcript is output regardless.
			const sidecarPath = await session.dumpLlmRequestToTmpDir().catch(() => undefined);
			const lines = [text];
			if (sidecarPath) {
				lines.push(
					"",
					`LLM request JSON: ${sidecarPath}`,
					"This file persists on disk and may contain raw context/secrets — treat accordingly.",
				);
			}
			await runtime.output(lines.join("\n"));
		},
		handleTui: thenClear(async (ctx, command) => {
			const { verb } = parseSubcommand(command.args);
			if (verb === "all") await ctx.handleDumpAllCommand();
			else if (verb === "anon") await ctx.handleDumpAnonCommand();
			else if (verb) ctx.showStatus("Usage: /dump [all|anon]");
			else await ctx.handleDumpCommand();
		}),
	},
	{
		name: "browser",
		icon: "globe",
		description: "Toggle browser eval-prelude headless vs visible mode",
		acpInputHint: "[headless|visible]",
		subcommands: subcommands({
			headless: "Switch to headless mode",
			visible: "Switch to visible mode",
		}),
		allowArgs: true,
		getTuiAutocompleteDescription: runtime => {
			if (!cfgBrowserEnabled.get(runtime.ctx.settings)) return "Browser: disabled";
			return cfgBrowserHeadless.get(runtime.ctx.settings) ? "Browser: headless" : "Browser: visible";
		},
		handle: async (command, runtime) => {
			if (!cfgBrowserEnabled.get(runtime.settings)) {
				return usage("Browser capability is disabled (enable in settings).", runtime);
			}
			const next = nextBrowserHeadless(command.args.toLowerCase(), cfgBrowserHeadless.get(runtime.settings));
			if (next === undefined) return usage("Usage: /browser [headless|visible]", runtime);
			cfgBrowserHeadless.set(runtime.settings, next);
			try {
				await applyBrowserModeChange(next);
			} catch (err) {
				// Setting was already mutated; surface the failure so the
				// user knows the browser is in an inconsistent state.
				await runtime.output(
					`Browser mode set to ${next ? "headless" : "visible"}, but applying it failed: ${errorMessage(err)}`,
				);
				return;
			}
			await runtime.output(`Browser mode: ${next ? "headless" : "visible"}`);
		},
		handleTui: thenClear(async (ctx, command) => {
			if (!cfgBrowserEnabled.get(settings)) {
				ctx.showWarning("Browser capability is disabled (enable in settings)");
				return;
			}
			const next = nextBrowserHeadless(command.args.toLowerCase(), cfgBrowserHeadless.get(settings));
			if (next === undefined) {
				ctx.showStatus("Usage: /browser [headless|visible]");
				return;
			}
			cfgBrowserHeadless.set(settings, next);
			try {
				await applyBrowserModeChange(next);
			} catch (error) {
				ctx.showWarning(`Failed to apply the browser mode: ${errorMessage(error)}`);
				return;
			}
			ctx.showStatus(`Browser mode: ${next ? "headless" : "visible"}`);
		}),
	},
	{
		name: "copy",
		icon: "copy",
		description: "Pick text or code from the conversation to copy",
		allowArgs: true,
		handleTui: async (command, runtime) => {
			const { ctx } = runtime;
			const arg = command.args.trim().toLowerCase();
			if (!arg) {
				clearSubmittedText(runtime);
				await ctx.showCopySelector();
				return;
			}
			if (arg === "local") {
				// Created first, so the copied path is one to cd into or drop files in.
				const localRoot = ctx.session.localRoot;
				await fs.mkdir(localRoot, { recursive: true });
				await copyToClipboard(localRoot);
				ctx.showStatus(`Copied ${shortenPath(localRoot)} to clipboard`);
			} else {
				const target = copyTarget(arg, ctx);
				if (typeof target === "object") {
					await copyToClipboard(target.text);
					ctx.showStatus(target.status);
				} else ctx.showStatus(target ?? "Usage: /copy [code|cmd|link|local]");
			}
			clearSubmittedText(runtime);
		},
	},
	{
		name: "open",
		icon: "globe",
		description: "Open the last link from the conversation in your browser (or pick one with /copy)",
		allowArgs: true,
		handleTui: thenClear((ctx, command) => {
			const arg = command.args.trim().toLowerCase();
			if (arg && arg !== "link" && arg !== "url") {
				ctx.showStatus(
					`Usage: /open [link]  (pick a specific link: /copy, ${formatKeyHint("right")} blocks, ${formatKeyHint("o")})`,
				);
				return;
			}
			const link = extractLastLink(ctx.session.messages);
			if (!link) {
				ctx.showStatus("No link to open.");
				return;
			}
			openPath(link.href);
			ctx.showStatus(`Opening ${link.href}`);
		}),
	},
];
