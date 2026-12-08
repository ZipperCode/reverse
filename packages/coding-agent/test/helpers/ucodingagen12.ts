/**
 * Session-tree node and message builders for tests.
 */
import type { AgentMessage } from "@reverse/agent";
import type { AssistantMessage } from "@reverse/ai";
import type { SessionEntry, SessionTreeNode } from "@reverse/coding-agent/session/session-entries";

let nodeCount = 0;

/** A session-tree message node (unique id); with `parent`, appended to its children. */
export function messageNode(role: "user" | "assistant", text: string, parent?: SessionTreeNode): SessionTreeNode {
	const timestamp = nodeCount;
	const message =
		role === "user"
			? { role, content: text, timestamp }
			: ({ role, content: [{ type: "text", text }], timestamp, stopReason: "stop" } as AgentMessage);
	return treeNode({ type: "message", message }, parent);
}

/** A session-tree node over `entry` (unique id, linked to `parent` and appended to its children). */
export function treeNode(
	entry: { type: SessionEntry["type"]; [field: string]: unknown },
	parent?: SessionTreeNode,
): SessionTreeNode {
	const node: SessionTreeNode = {
		entry: {
			id: `e${nodeCount++}`,
			parentId: parent?.entry.id ?? null,
			timestamp: "2026-01-01T00:00:00.000Z",
			...entry,
		} as SessionEntry,
		children: [],
	};
	parent?.children.push(node);
	return node;
}

/** Append a linear run of message nodes under `parent`; the last one. */
export function messageChain(parent: SessionTreeNode, ...turns: ["user" | "assistant", string][]): SessionTreeNode {
	return turns.reduce((tail, [role, text]) => messageNode(role, text, tail), parent);
}

/** The first row containing `needle`; throws when none does. */
export function rowWith(rows: string[], needle: string): string {
	const row = rows.find(line => line.includes(needle));
	if (!row) throw new Error(`row containing ${JSON.stringify(needle)} not rendered`);
	return row;
}

const zeroTokens = { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 };

/** A settled Anthropic assistant message with zero usage; `extra` overrides any field. */
export function assistantMessage(
	content: AssistantMessage["content"],
	extra: Partial<AssistantMessage> = {},
): AssistantMessage {
	return {
		role: "assistant",
		content,
		api: "anthropic-messages",
		provider: "anthropic",
		model: "claude-sonnet-4-5",
		usage: { ...zeroTokens, totalTokens: 0, cost: { ...zeroTokens, total: 0 } },
		stopReason: "stop",
		timestamp: 0,
		...extra,
	};
}
