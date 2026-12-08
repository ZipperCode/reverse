import { afterEach, beforeEach } from "bun:test";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import type { AssistantMessage } from "@reverse/ai";
import type { CreateAgentSessionOptions } from "@reverse/coding-agent/sdk";
import { closeModelCache } from "@reverse/catalog/model-cache";
import { AgentStorage } from "@reverse/coding-agent/session/agent-storage";
import { HistoryStorage } from "@reverse/coding-agent/session/history-storage";
import { closeSessionIndex } from "@reverse/coding-agent/session/session-index";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import { closeTranscriptIndex } from "@reverse/coding-agent/session/transcript-index";
import { getConfigRootDir, removeWithRetries, setAgentDir } from "@reverse/utils";

/** Points the agent dir at a fresh temp dir (with a `project` cwd inside) for each test, then restores it. */
export function useTempAgentDir(prefix: string): { dir: string; cwd: string } {
	const original = process.env.REVERSE_CODING_AGENT_DIR;
	const dirs = { dir: "", cwd: "" };
	beforeEach(() => {
		closeSessionIndex();
		dirs.dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
		dirs.cwd = path.join(dirs.dir, "project");
		fs.mkdirSync(dirs.cwd, { recursive: true });
		setAgentDir(dirs.dir);
	});
	afterEach(async () => {
		// Windows cannot delete the open history.db.
		closeSessionIndex();
		closeTranscriptIndex();
		HistoryStorage.close();
		AgentStorage.close();
		closeModelCache();
		if (original) {
			setAgentDir(original);
		} else {
			setAgentDir(path.join(getConfigRootDir(), "agent"));
			delete process.env.REVERSE_CODING_AGENT_DIR;
		}
		await removeWithRetries(dirs.dir);
	});
	return dirs;
}

/** `createAgentSession` options for an in-memory session with every discovery source disabled. */
export function bareSessionOptions(cwd: string) {
	return {
		cwd,
		agentDir: cwd,
		sessionManager: SessionManager.inMemory(),
		disableExtensionDiscovery: true,
		skills: [],
		contextFiles: [],
		promptTemplates: [],
		slashCommands: [],
		rules: [],
		enableMCP: false,
		enableLsp: false,
	} satisfies CreateAgentSessionOptions;
}

/** Writes `entries` as a JSONL session file. */
export async function writeJsonl(file: string, entries: object[]): Promise<string> {
	await Bun.write(file, `${entries.map(entry => JSON.stringify(entry)).join("\n")}\n`);
	return file;
}

/** An assistant message with zero usage; `overrides` replace any field. */
export function assistant(
	content: AssistantMessage["content"],
	overrides: Partial<AssistantMessage> = {},
): AssistantMessage {
	return {
		role: "assistant",
		content,
		api: "anthropic-messages",
		provider: "anthropic",
		model: "claude-sonnet-4-5",
		usage: {
			input: 0,
			output: 0,
			cacheRead: 0,
			cacheWrite: 0,
			totalTokens: 0,
			cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 },
		},
		stopReason: "stop",
		timestamp: 1,
		...overrides,
	};
}
