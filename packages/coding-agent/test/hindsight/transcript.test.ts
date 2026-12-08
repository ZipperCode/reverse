import { expect, it } from "bun:test";
import type { AgentMessage } from "@reverse/agent";
import { countUserTurns, extractMessages } from "@reverse/coding-agent/hindsight/transcript";
import { stripImagesFromMessage } from "@reverse/coding-agent/session/messages";
import type { SessionMessageEntry } from "@reverse/coding-agent/session/session-entries";

it("countUserTurns recounts a user message after its images are stripped in place", () => {
	const message: AgentMessage = {
		role: "user",
		content: [{ type: "image", data: "aGVsbG8=", mimeType: "image/png" }],
		timestamp: 0,
	};
	const entries: SessionMessageEntry[] = [
		{ type: "message", id: "m1", parentId: null, timestamp: new Date(0).toISOString(), message },
	];
	const userCount = () => extractMessages(entries).filter(m => m.role === "user").length;
	expect(countUserTurns(entries)).toBe(userCount());
	expect(stripImagesFromMessage(message)).toBe(1);
	expect(userCount()).toBe(1);
	expect(countUserTurns(entries)).toBe(1);
});
