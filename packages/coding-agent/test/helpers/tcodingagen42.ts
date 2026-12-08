import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { $ } from "bun";
import { Agent, type AgentTool } from "@reverse/agent";
import type { MockModel } from "@reverse/ai/providers/mock";
import { ModelRegistry } from "@reverse/coding-agent/config/model-registry";
import { Settings } from "@reverse/coding-agent/config/settings";
import { AgentSession } from "@reverse/coding-agent/session/agent-session";
import type { AgentSessionConfig } from "@reverse/coding-agent/session/agent-session-types";
import type { AuthStorage } from "@reverse/coding-agent/session/auth-storage";
import { SessionManager } from "@reverse/coding-agent/session/session-manager";
import type { TempDir } from "@reverse/utils";
import { CONSERVATIVE_EMOJI } from "@reverse/tui/theme/contract";
import { initTheme } from "../../src/ui/theme/service";

type AdvisorOptions = Pick<
	AgentSessionConfig,
	"advisorTools" | "advisorStreamFn" | "advisorGetToolContext" | "advisorConfigs"
>;

/**
 * An in-memory session whose primary streams `primary`, with the advisor role
 * set to anthropic/claude-sonnet-4-5 and the advisor enabled.
 */
export function createAdvisedSession(
	options: {
		authStorage: AuthStorage;
		dir: TempDir;
		primary: MockModel;
		tools?: AgentTool[];
		settings?: Readonly<Record<string, unknown>>;
	} & AdvisorOptions,
): AgentSession {
	const { authStorage, dir, primary, tools = [], settings: overrides, ...advisor } = options;
	const settings = Settings.isolated({ "compaction.enabled": false, "todo.enabled": false, ...overrides });
	const session = new AgentSession({
		agent: new Agent({
			getApiKey: () => "test-key",
			initialState: { model: primary, systemPrompt: [], tools },
			streamFn: primary.stream,
		}),
		sessionManager: SessionManager.inMemory(dir.path()),
		settings,
		modelRegistry: new ModelRegistry(authStorage, dir.join("models.yml")),
		...advisor,
	});
	settings.setModelRole("advisor", "anthropic/claude-sonnet-4-5");
	if (!session.setAdvisorEnabled(true)) throw new Error("Expected the advisor to activate");
	return session;
}

/** The dark truecolor theme the git TUI tests paint with. */
export function initGitTuiTheme(): void {
	initTheme({
		dark: "dark",
		light: "dark",
		capabilities: {
			truecolor: true,
			colors: 16_777_216,
			dark: true,
			emoji: CONSERVATIVE_EMOJI,
			styledUnderlines: false,
		},
	});
}

/** Run `run` in a fresh git repo whose first commit holds `committed`; `dirty` is written after it. */
export async function withGitRepo(
	committed: Record<string, string | Uint8Array>,
	dirty: Record<string, string | Uint8Array>,
	run: (repo: string) => Promise<void>,
): Promise<void> {
	const repo = await fs.mkdtemp(path.join(os.tmpdir(), "omp-git-tui-"));
	try {
		await $`git init --initial-branch=main`.cwd(repo).quiet();
		await $`git config user.name "Test User"`.cwd(repo).quiet();
		await $`git config user.email "test@example.com"`.cwd(repo).quiet();
		for (const file in committed) await Bun.write(path.join(repo, file), committed[file]!);
		await $`git add -A`.cwd(repo).quiet();
		await $`git commit -m base`.cwd(repo).quiet();
		for (const file in dirty) await Bun.write(path.join(repo, file), dirty[file]!);
		await run(repo);
	} finally {
		await fs.rm(repo, { recursive: true, force: true });
	}
}
