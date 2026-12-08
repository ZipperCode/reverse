/** Bash intent interceptor: blocks shell patterns (`grep`, `cat`, …) that a dedicated tool should handle. */
import {
	extractFlatShellCommandSegments,
	readShellWord,
	tokenizeShellSegments,
	withoutLeadingEnvironmentAssignments,
} from "./shell-tokenize";
import type { Settings } from "../config/settings";
import {
	type BashInterceptorRule,
	cfgBashInterceptorEnabled,
	cfgBashInterceptorPatterns,
	DEFAULT_BASH_INTERCEPTOR_RULES,
} from "../exec/settings";

export interface InterceptionResult {
	/** If true, the bash command should be blocked */
	block: boolean;
	/** Error message to return instead of executing */
	message?: string;
	/** Suggested tool to use instead */
	suggestedTool?: string;
}

/**
 * Unwraps command invocation wrappers for bash interception:
 * 1. `command [-p] [--]` wrapper
 * 2. Standard executable paths: `/bin/<cmd>` or `/usr/bin/<cmd>`
 * 3. Quoting or backslash-escaping on the first command word (e.g. `"grep"`, `'grep'`, `\grep`)
 *
 * Does not unwrap custom paths (e.g. `./custom/grep`), does not interpret eval/env/subshells,
 * and preserves the original command for display.
 * Returns the normalized equivalent command string if unwrapped, or null if no unwrapping occurred.
 */
export function unwrapCommandInvocation(command: string): string | null {
	let current = command.trimStart();
	if (current.length === 0) return null;

	let unwrapped = false;
	const firstWord = readShellWord(current);
	if (!firstWord || firstWord === "unterminated") return null;

	if (firstWord.value === "command") {
		let rest = firstWord.rest;
		while (rest.length > 0) {
			const next = readShellWord(rest);
			if (!next || next === "unterminated") return null;
			if (next.value === "-p") {
				rest = next.rest;
			} else if (next.value === "--") {
				rest = next.rest;
				break;
			} else if (next.value.startsWith("-")) {
				// Unsupported flags for `command` (e.g. -v, -V) - do not unwrap
				return null;
			} else {
				// Reached command name
				break;
			}
		}
		if (rest.length === 0) return null;
		current = rest.trimStart();
		unwrapped = true;
	}

	const cmdWord = readShellWord(current);
	if (!cmdWord || cmdWord === "unterminated") return null;

	let baseName = cmdWord.value;
	let isStandardPath = false;

	if (baseName.startsWith("/bin/") || baseName.startsWith("\\bin\\")) {
		const sub = baseName.slice(5);
		if (sub.length > 0 && !sub.includes("/") && !sub.includes("\\")) {
			baseName = sub;
			isStandardPath = true;
		}
	} else if (baseName.startsWith("/usr/bin/") || baseName.startsWith("\\usr\\bin\\")) {
		const sub = baseName.slice(9);
		if (sub.length > 0 && !sub.includes("/") && !sub.includes("\\")) {
			baseName = sub;
			isStandardPath = true;
		}
	}

	// Do not treat custom or non-standard paths (e.g. ./custom/grep, /opt/bin/grep) as standard commands
	if (!isStandardPath && (cmdWord.value.includes("/") || cmdWord.value.includes("\\"))) {
		return null;
	}

	// Check if the command word in `current` was quoted or escaped
	const isBareWord =
		current.startsWith(baseName) &&
		(current.length === baseName.length || /[\s\t\n\r]/.test(current[baseName.length]));
	const isQuotedOrEscaped = !isBareWord;

	if (!unwrapped && !isStandardPath && !isQuotedOrEscaped) {
		return null;
	}

	return cmdWord.rest.length > 0 ? `${baseName} ${cmdWord.rest}` : baseName;
}
function interceptionCandidates(command: string): string[] {
	const candidates: string[] = [];
	const seen = new Set<string>();

	const addCandidate = (text: string | null | undefined) => {
		if (!text) return;
		const trimmed = text.trim();
		if (trimmed.length === 0 || seen.has(trimmed)) return;
		seen.add(trimmed);
		candidates.push(trimmed);

		const unwrapped = unwrapCommandInvocation(trimmed);
		if (unwrapped && !seen.has(unwrapped)) {
			seen.add(unwrapped);
			candidates.push(unwrapped);
		}
	};

	addCandidate(command);
	for (const segment of extractFlatShellCommandSegments(command)) {
		// A stage reading piped stdin cannot be replaced by any dedicated tool.
		if (segment.pipedStdin) continue;
		addCandidate(segment.text);
		const withoutAssignments = withoutLeadingEnvironmentAssignments(segment.text);
		if (withoutAssignments) addCandidate(withoutAssignments);
	}
	return candidates;
}

/** Check whether a bash command matches a rule whose suggested tool is available. */
export function checkBashInterception(
	command: string,
	availableTools: string[],
	rules: BashInterceptorRule[] = DEFAULT_BASH_INTERCEPTOR_RULES,
	originalCommand = command,
): InterceptionResult {
	const candidates = interceptionCandidates(command);
	for (const rule of rules) {
		if (!availableTools.includes(rule.tool)) continue;
		let regex: RegExp;
		try {
			regex = new RegExp(rule.pattern, rule.flags ?? "");
		} catch {
			continue;
		}
		for (const candidate of candidates) {
			// A configured global or sticky regex carries state across calls.
			regex.lastIndex = 0;
			if (!regex.test(candidate)) continue;
			return {
				block: true,
				message: `Blocked: ${rule.message}\n\nOriginal command: ${originalCommand}`,
				suggestedTool: rule.tool,
			};
		}
	}
	return { block: false };
}

/**
 * The interceptor's message for a shell command, or undefined when it may run. Checks both the raw
 * command and `command` (after a leading `cd … &&`); commands led by a session tool command pass,
 * and `name` (a bash service) drops rules redirecting to `bash`.
 */
export function bashInterception(
	settings: Settings,
	rawCommand: string,
	command: string,
	name: string | undefined,
	toolNames: string[],
	toolCommands: ReadonlySet<string>,
): string | undefined {
	if (!cfgBashInterceptorEnabled.get(settings)) return undefined;
	const rules = cfgBashInterceptorPatterns.get(settings).filter(rule => !name || rule.tool !== "bash");
	for (const commandToCheck of rawCommand === command ? [command] : [rawCommand, command]) {
		const first = tokenizeShellSegments(commandToCheck)[0]?.[0];
		if (first !== undefined && toolCommands.has(first)) continue;
		const interception = checkBashInterception(commandToCheck, toolNames, rules, rawCommand);
		if (interception.block) return interception.message ?? "Command blocked";
	}
	return undefined;
}
