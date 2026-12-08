import type { AsyncJobManager } from "@reverse/coding-agent/async/job-manager";
import { Settings } from "@reverse/coding-agent/config/settings";
import type { ExecutorOptions } from "@reverse/coding-agent/task/executor";
import type { SingleResult } from "@reverse/coding-agent/task/task-details";
import type { ToolSession } from "@reverse/coding-agent/tools";

export function vibeParent(
	asyncJobManager: AsyncJobManager,
	{ settings = Settings.isolated(), ...overrides }: Partial<ToolSession> = {},
): ToolSession {
	return {
		cwd: "/tmp",
		settings,
		asyncJobManager,
		getSessionId: () => "vibe-parent-session",
		getSessionFile: () => null,
		getArtifactsDir: () => null,
		taskDepth: 0,
		enableLsp: false,
		...overrides,
	} as ToolSession;
}

export function finishedVibeRun(options: Pick<ExecutorOptions, "index" | "id" | "agent" | "task">): SingleResult {
	return {
		index: options.index,
		id: options.id,
		agent: options.agent.name,
		agentSource: options.agent.source,
		task: options.task,
		exitCode: 0,
		output: "done",
		stderr: "",
		truncated: false,
		durationMs: 1,
		tokens: 0,
		requests: 0,
	};
}
