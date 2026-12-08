import { afterEach, beforeAll, describe, expect, it } from "bun:test";
import { resetSettingsForTest, Settings, settings } from "@reverse/coding-agent/config/settings";
import { cfgMcpRenderMarkdownResults } from "@reverse/coding-agent/mcp/settings";
import { MCPTool } from "@reverse/coding-agent/mcp/tool-bridge";
import type { MCPToolDefinition } from "@reverse/coding-agent/mcp/types";
import { formatOutputNotice, type OutputMeta } from "@reverse/coding-agent/tools/output-meta-format";
import { currentTheme } from "@reverse/tui/theme/runtime";
import { toolText } from "./helpers/tool-text";
import { createMockConnection, createMockTransport } from "./mcp-test-utils";

beforeAll(async () => {
	resetSettingsForTest();
	await Settings.init({ inMemory: true, cwd: process.cwd() });
}, 15_000);

afterEach(() => {
	cfgMcpRenderMarkdownResults.set(settings, true);
});

function makeDefinition(): MCPToolDefinition {
	return {
		name: "search_events",
		description: "Search Sentry events",
		inputSchema: {
			type: "object",
			properties: { query: { type: "string" } },
			required: ["query"],
		},
	};
}

describe("MCP tool rendering", () => {
	it.each([
		[false, "tool.mcp", '{"ok":true}', "ok: true"],
		[true, "status.error", "Error: denied", "Error: denied"],
	] as const)("replaces the pending header when the call completes (error: %s)", (isError, icon, text, body) => {
		const connection = createMockConnection({ tools: {} }, createMockTransport(new Map()));
		const tool = new MCPTool({ ...connection, name: "sentry" }, makeDefinition());
		const rendered = toolText({
			name: tool.name,
			args: { query: "level:error" },
			result: {
				content: [{ type: "text", text }],
				details: { serverName: "sentry", mcpToolName: "search_events", isError },
				isError,
			},
			width: 160,
		});
		const symbols = currentTheme().symbols;
		expect(rendered).toContain(`${symbols.symbol(icon)} sentry/search_events`);
		expect(rendered).toContain(body);
		expect(rendered).not.toContain(symbols.symbol("status.pending"));
	});

	it("strips the spill notice from the body and surfaces the artifact link once", () => {
		const meta: OutputMeta = {
			truncation: {
				direction: "tail",
				truncatedBy: "bytes",
				totalLines: 100,
				totalBytes: 8000,
				outputLines: 4,
				outputBytes: 160,
				maxBytes: 1024,
				shownRange: { start: 97, end: 100 },
				artifactId: "7",
			},
		};
		// Mirror what the spill wrapper emits: the truncated body with the
		// LLM-facing notice appended (via formatOutputNotice) plus meta.truncation.
		const body = "event 97\nevent 98\nevent 99\nevent 100";
		const rendered = toolText({
			name: "mcp__evk_peek",
			args: {},
			result: {
				content: [{ type: "text", text: body + formatOutputNotice(meta) }],
				details: { serverName: "evk", mcpToolName: "peek", meta },
			},
			expanded: true,
			width: 160,
		});

		expect(rendered).toContain("event 97");
		expect(rendered).toContain("event 100");
		expect(rendered).toContain("local://7.log");
		// The link appears exactly once, proving the inline notice was not echoed twice.
		expect(rendered.split("local://7.log").length - 1).toBe(1);
	});

	it("renders 30-line MCP output capped to 4 lines when collapsed and expanded in both plain and markdown branches", () => {
		const lines30 = Array.from({ length: 30 }, (_, i) => `content row ${i + 1}`).join("\n");
		const result = {
			content: [{ type: "text" as const, text: lines30 }],
			details: { serverName: "docs", mcpToolName: "fetch" },
		};

		for (const markdownEnabled of [false, true]) {
			cfgMcpRenderMarkdownResults.set(settings, markdownEnabled);
			const collapsed = toolText({
				name: "mcp__docs_fetch",
				args: { query: "q" },
				result,
				expanded: false,
				width: 160,
			});
			expect(collapsed).toContain("content row 1");
			expect(collapsed).toContain("content row 4");
			expect(collapsed).not.toContain("content row 30");
			expect(collapsed).toContain("26 more lines");

			const expanded = toolText({
				name: "mcp__docs_fetch",
				args: { query: "q" },
				result,
				expanded: true,
				width: 160,
			});
			expect(expanded).toContain("content row 1");
			expect(expanded).toContain("content row 12");
		}
	});

	it("applies generic fallback with 4-line collapsed and uncapped expanded output", () => {
		const lines30 = Array.from({ length: 30 }, (_, i) => `generic row ${i + 1}`).join("\n");
		const collapsed = toolText({
			name: "custom_generic",
			args: { path: "demo.txt" },
			result: { content: [{ type: "text", text: lines30 }] },
			expanded: false,
			width: 120,
		});
		expect(collapsed).toContain("generic row 1");
		expect(collapsed).toContain("generic row 4");
		expect(collapsed).not.toContain("generic row 30");
		expect(collapsed).toContain("26 more lines");

		const expanded = toolText({
			name: "custom_generic",
			args: { path: "demo.txt" },
			result: { content: [{ type: "text", text: lines30 }] },
			expanded: true,
			width: 120,
		});
		expect(expanded).toContain("generic row 1");
		expect(expanded).toContain("generic row 30");
		expect(expanded).not.toContain("26 more lines");
	});

	it("handles missing details and bracket-leading invalid JSON", () => {
		const rendered = toolText({
			name: "mcp__srv_fn",
			args: {},
			result: { content: [{ type: "text", text: "[not valid JSON\nsecond line" }] },
			width: 120,
		});
		expect(rendered).toContain("MCP");
		expect(rendered).toContain("[not valid JSON");
	});
});
