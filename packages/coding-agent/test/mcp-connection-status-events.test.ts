import { describe, expect, it } from "bun:test";
import { MCPManager } from "@reverse/coding-agent/mcp/manager";
import type { McpConnectionStatusEvent } from "@reverse/coding-agent/mcp/startup-events";
import type { MCPServerConfig } from "@reverse/coding-agent/mcp/types";
import { TempDir } from "@reverse/utils";

const FIXTURE_PATH = `${import.meta.dir}/fixtures/many-tools-mcp.ts`;

describe("MCPManager connection status events", () => {
	it("reports connecting, success, and failure from discovered servers, with the failure's source path", async () => {
		using dir = TempDir.createSync("@reverse-mcp-status-");
		const manager = new MCPManager(dir.path());
		const events: McpConnectionStatusEvent[] = [];
		const sourcePath = dir.join(".codex", "config.toml");
		try {
			const result = await manager.connectServers(
				{
					alpha: {
						type: "stdio",
						command: process.execPath,
						args: [FIXTURE_PATH],
					},
					invalid: { type: "stdio", command: "" },
					missing: { type: "stdio", command: dir.join("missing-mcp-server") },
				},
				{ missing: { provider: "codex", providerName: "Codex", path: sourcePath, level: "project" } },
				event => events.push(event),
				0, // Wait for every fixture to settle.
			);
			const invalid = 'Server "invalid": stdio server requires "command" field';
			const missing = result.errors.get("missing") ?? "";
			expect(result.connectedServers).toEqual(["alpha"]);
			expect(result.errors.get("invalid")).toBe(invalid);
			expect(missing).toMatch(/ENOENT|No such file|not found|os error 2/i);
			expect(events[0]).toEqual({ type: "connecting", serverNames: ["alpha", "invalid", "missing"] });
			expect(events).toHaveLength(4);
			expect(events.slice(1)).toEqual(
				expect.arrayContaining([
					{ type: "connected", serverName: "alpha" },
					{ type: "failed", serverName: "invalid", error: invalid },
					expect.objectContaining({ type: "failed", serverName: "missing", error: missing, sourcePath }),
				]),
			);
		} finally {
			await manager.disconnectAll();
		}
	});

	it("retains exit code, stderr, phase and degraded status when a stdio server fails early", async () => {
		using dir = TempDir.createSync("@reverse-mcp-status-");
		const manager = new MCPManager(dir.path());
		const events: McpConnectionStatusEvent[] = [];
		const workingServer: MCPServerConfig = {
			type: "stdio",
			command: process.execPath,
			args: [FIXTURE_PATH],
		};
		const failingServer: MCPServerConfig = {
			type: "stdio",
			command: process.execPath,
			args: ["-e", "process.stderr.write('r2mcp: cannot open shared object r_core.dll\\n'); process.exit(42)"],
		};

		try {
			const result = await manager.connectServers(
				{ radare2: failingServer, helper: workingServer },
				{},
				event => events.push(event),
				0,
			);

			expect(result.connectedServers).toContain("helper");
			expect(manager.getConnectionStatus("helper")).toBe("connected");

			expect(result.connectedServers).not.toContain("radare2");
			expect(manager.getConnectionStatus("radare2")).toBe("disconnected");
			const failureMsg = result.errors.get("radare2") ?? "";
			expect(failureMsg).toContain("42");
			expect(failureMsg).toContain('"initialize"');
			expect(failureMsg).toContain("cannot open shared object r_core.dll");

			const failedEvent = events.find(e => e.type === "failed" && e.serverName === "radare2");
			expect(failedEvent).toBeDefined();
			if (failedEvent && failedEvent.type === "failed") {
				expect(failedEvent.exitCode).toBe(42);
				expect(failedEvent.phase).toBe("initialize");
				expect(failedEvent.stderr).toContain("cannot open shared object r_core.dll");
			}

			expect(manager.getServerFailure("radare2")).toBe(failureMsg);
		} finally {
			await manager.disconnectAll();
		}
	});

	it("captures phase initialize and stderr when a server times out during initial connection", async () => {
		using dir = TempDir.createSync("@reverse-mcp-status-");
		const manager = new MCPManager(dir.path());
		const events: McpConnectionStatusEvent[] = [];
		const hangingServer: MCPServerConfig = {
			type: "stdio",
			command: process.execPath,
			args: ["-e", "process.stderr.write('r2mcp: loading symbols slowly...\\n'); await Bun.sleep(60_000)"],
			timeout: 300,
		};

		try {
			const result = await manager.connectServers({ slow: hangingServer }, {}, event => events.push(event), 0);

			expect(result.connectedServers).not.toContain("slow");
			expect(manager.getConnectionStatus("slow")).toBe("connecting");
			await manager.disconnectServer("slow");
			expect(manager.getConnectionStatus("slow")).toBe("disconnected");

			const failureMsg = result.errors.get("slow") ?? "";
			expect(failureMsg).toContain('"initialize"');
			expect(failureMsg).toContain("timed out");
			expect(failureMsg).toContain("loading symbols slowly...");

			const failedEvent = events.find(e => e.type === "failed" && e.serverName === "slow");
			expect(failedEvent).toBeDefined();
			if (failedEvent && failedEvent.type === "failed") {
				expect(failedEvent.phase).toBe("initialize");
				expect(failedEvent.stderr).toContain("loading symbols slowly...");
			}
		} finally {
			await manager.disconnectAll();
		}
	});
});
