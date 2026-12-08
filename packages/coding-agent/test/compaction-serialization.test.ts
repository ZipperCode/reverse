import { describe, expect, it } from "bun:test";
import { serializeConversation } from "@reverse/agent/compaction/utils";
import type { Message } from "@reverse/ai";
import { assistantMsg } from "./utilities";

const toolResult = (text: string): Message => ({
	role: "toolResult",
	toolCallId: "tc1",
	toolName: "read",
	content: [{ type: "text", text }],
	isError: false,
	timestamp: 0,
});

describe("serializeConversation", () => {
	it("truncates long tool results only", () => {
		const result = serializeConversation([toolResult("x".repeat(5000))]);
		expect(result).toContain("[... 3000 more characters truncated]");
		expect(result).toContain(`[Tool Result]: ${"x".repeat(2000)}`);
		expect(result).not.toContain("x".repeat(3000));

		const short = "x".repeat(1500);
		expect(serializeConversation([toolResult(short)])).toBe(`[Tool Result]: ${short}`);
	});

	it("does not truncate assistant or user messages", () => {
		const longText = "y".repeat(5000);
		const result = serializeConversation([
			{ role: "user", content: [{ type: "text", text: longText }], timestamp: 0 },
			assistantMsg(longText),
		]);
		expect(result).not.toContain("truncated");
		expect(result.split(longText)).toHaveLength(3);
	});

	it("retains artifact and evidence references from the tail of long tool results", () => {
		const longContent = `${"x".repeat(5000)}\nFull output: artifact://session/r2-1\nEvidence: ev_fact_abc123`;
		const messages: Message[] = [
			{
				role: "toolResult",
				toolCallId: "tc1",
				toolName: "r2_inspect",
				content: [{ type: "text", text: longContent }],
				isError: false,
				timestamp: Date.now(),
			},
		];

		const result = serializeConversation(messages);

		expect(result).toContain("artifact://session/r2-1");
		expect(result).toContain("ev_fact_abc123");
		expect(result).toContain("characters truncated");
	});
});
