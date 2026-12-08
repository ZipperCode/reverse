import { describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { Settings } from "@reverse/coding-agent/config/settings";
import { FeatureGraphTool, ReplicationLedgerTool, type ToolSession } from "@reverse/coding-agent/tools";
import { BUILTIN_TOOL_NAMES, normalizeToolName } from "@reverse/coding-agent/tools/builtin-names";
import { removeWithRetries } from "@reverse/utils";

function createTestSession(cwd: string): ToolSession {
	return {
		cwd,
		hasUI: false,
		getSessionFile: () => null,
		getSessionSpawns: () => "*",
		settings: Settings.isolated({ "tools.commands": false }),
	};
}

describe("FeatureGraphTool", () => {
	it("registers feature_graph with aliases and read/write approval tiers", () => {
		expect(BUILTIN_TOOL_NAMES).toContain("feature_graph");
		expect(normalizeToolName("feature-graph")).toBe("feature_graph");
		expect(normalizeToolName("feature_trace")).toBe("feature_graph");

		const tool = new FeatureGraphTool(createTestSession("/tmp"));
		expect(tool.approval({ action: "show" })).toBe("read");
		expect(tool.approval({ action: "list" })).toBe("read");
		expect(tool.approval({ action: "trace", graph_id: "g", seeds: ["login"] })).toBe("read");
		expect(tool.approval({ action: "trace", graph_id: "g", seeds: ["login"], bind_item_id: "spec_1" })).toBe("write");
		expect(tool.approval({ action: "build_js", path: "." })).toBe("write");
		expect(tool.approval({ action: "build_android", path: "." })).toBe("write");
	});

	it("builds a cross-module JS/Electron feature graph, traces renderer->IPC->HTTP->persistence, and tracks unresolved dynamic calls", async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "rev-fg-js-"));
		try {
			const appDir = path.join(tmpDir, "sample-electron");
			await fs.mkdir(appDir, { recursive: true });

			await fs.writeFile(
				path.join(appDir, "renderer.ts"),
				[
					'import { sendLogin } from "./preload";',
					"export async function submitLoginForm() {",
					"  const res = await sendLogin();",
					'  localStorage.setItem("auth_token", res.token);',
					'  router.push("/dashboard");',
					"}",
				].join("\n"),
			);
			await fs.writeFile(
				path.join(appDir, "preload.ts"),
				[
					'contextBridge.exposeInMainWorld("authBridge", {});',
					"export function sendLogin() {",
					'  return ipcRenderer.invoke("auth:login");',
					"}",
				].join("\n"),
			);
			await fs.writeFile(
				path.join(appDir, "main.ts"),
				[
					"function registerAuthHandlers() {",
					'  ipcMain.handle("auth:login", async () => {',
					'    const resp = await axios.post("/api/v1/auth/login");',
					"    await fetch(dynamicEndpointUrl);",
					'    fs.writeFileSync("session.json", JSON.stringify(resp));',
					"    return resp;",
					"  });",
					"}",
				].join("\n"),
			);

			const session = createTestSession(tmpDir);
			const tool = new FeatureGraphTool(session);
			const ledgerTool = new ReplicationLedgerTool(session);

			const buildRes = await tool.execute("b1", {
				action: "build_js",
				path: "sample-electron",
				graph_id: "desktop-app",
			});
			expect(buildRes.details.graph?.stats.files_analyzed).toBe(3);
			expect(
				buildRes.details.graph?.unresolved.some(
					u => u.kind === "http_call" && u.expression.includes("dynamicEndpointUrl"),
				),
			).toBe(true);

			const upsertRes = await ledgerTool.execute("u1", {
				action: "upsert",
				items: [
					{
						feature: "auth.login",
						layer: "feature_flow",
						title: "Login submission flow",
						target: "submitLoginForm",
						min_assurance: "static_candidate",
						required_cases: ["happy_path"],
					},
				],
			});
			const itemId = upsertRes.details.ledger!.items[0]!.id;

			const traceRes = await tool.execute("t1", {
				action: "trace",
				graph_id: "desktop-app",
				seeds: ["submitLoginForm"],
				direction: "downstream",
				feature: "auth.login",
				bind_item_id: itemId,
			});

			const trace = traceRes.details.trace!;
			expect(trace.touches.ipc_channels.some(n => n.label === "auth:login")).toBe(true);
			expect(trace.touches.endpoints.some(n => n.label === "POST /api/v1/auth/login")).toBe(true);
			expect(trace.touches.routes.some(n => n.label === "/dashboard")).toBe(true);
			expect(trace.touches.persistence.some(n => n.label === "localStorage[auth_token]")).toBe(true);
			expect(trace.touches.persistence.some(n => n.label === "fs:session.json")).toBe(true);
			expect(trace.unresolved.length).toBeGreaterThanOrEqual(1);
			expect(traceRes.details.bound_item_id).toBe(itemId);

			const listRes = await tool.execute("l1", { action: "list" });
			expect(listRes.details.graphs?.some(g => g.graph_id === "desktop-app")).toBe(true);

			const showRes = await tool.execute("s1", { action: "show", graph_id: "desktop-app" });
			expect(showRes.details.graph?.graph_id).toBe("desktop-app");
		} finally {
			await removeWithRetries(tmpDir);
		}
	});

	it("builds an Android feature graph from manifest + Java sources and rejects missing graph_id", async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "rev-fg-android-"));
		try {
			const apkDir = path.join(tmpDir, "decompiled");
			await fs.mkdir(apkDir, { recursive: true });
			await fs.writeFile(
				path.join(apkDir, "AndroidManifest.xml"),
				[
					"<manifest>",
					'  <activity android:name=".CheckoutActivity">',
					'    <intent-filter><data android:scheme="shopapp" android:host="checkout"/></intent-filter>',
					"  </activity>",
					"</manifest>",
				].join("\n"),
			);
			await fs.writeFile(
				path.join(apkDir, "CheckoutActivity.java"),
				[
					"public class CheckoutActivity {",
					'  static { System.loadLibrary("signer"); }',
					"  public native String signOrder(String payload);",
					'  @POST("/v2/orders/create")',
					"  public void createOrder() {",
					'    getSharedPreferences("checkout_prefs", 0);',
					"    startActivity(new Intent(this, ReceiptActivity.class));",
					"  }",
					"}",
				].join("\n"),
			);

			const tool = new FeatureGraphTool(createTestSession(tmpDir));
			const buildRes = await tool.execute("b2", {
				action: "build_android",
				path: "decompiled",
				graph_id: "shop-apk",
			});
			expect(buildRes.details.graph?.platform).toBe("android");

			const traceRes = await tool.execute("t2", {
				action: "trace",
				graph_id: "shop-apk",
				seeds: ["CheckoutActivity"],
				direction: "both",
			});
			const trace = traceRes.details.trace!;
			expect(trace.touches.endpoints.some(n => n.label === "POST /v2/orders/create")).toBe(true);
			expect(trace.touches.persistence.some(n => n.label === "SharedPreferences:checkout_prefs")).toBe(true);
			expect(trace.touches.native_symbols.some(n => n.label === "libsigner.so")).toBe(true);
			expect(trace.touches.native_symbols.some(n => n.label === "CheckoutActivity.signOrder")).toBe(true);
			expect(trace.touches.components.some(n => n.label === "ReceiptActivity")).toBe(true);

			// Failure path: missing graph
			await expect(tool.execute("t3", { action: "trace", graph_id: "nonexistent", seeds: ["foo"] })).rejects.toThrow(
				"not found",
			);
		} finally {
			await removeWithRetries(tmpDir);
		}
	});
});
