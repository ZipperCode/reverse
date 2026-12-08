import { describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { Settings } from "@reverse/coding-agent/config/settings";
import { EvidenceStore } from "@reverse/coding-agent/evidence/store";
import { ReplicationLedgerTool, UiSurfaceCaptureTool, type ToolSession } from "@reverse/coding-agent/tools";
import type { AdbRunner } from "@reverse/coding-agent/tools/adb-observe";
import { BUILTIN_TOOL_NAMES, normalizeToolName } from "@reverse/coding-agent/tools/builtin-names";
import type { BrowserReverseRunner } from "@reverse/coding-agent/tools/js-hook-preset";
import {
	parseAndroidUiHierarchyXml,
	parseAxTreeLines,
	type DesktopSurfaceRunner,
} from "@reverse/coding-agent/tools/ui-surface-capture";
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

const MINIMAL_PNG = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d]);

describe("UiSurfaceCaptureTool", () => {
	it("registers ui_surface_capture with expected aliases and approval tiers", () => {
		expect(BUILTIN_TOOL_NAMES).toContain("ui_surface_capture");
		expect(normalizeToolName("ui-surface-capture")).toBe("ui_surface_capture");
		expect(normalizeToolName("ui_capture")).toBe("ui_surface_capture");

		const tool = new UiSurfaceCaptureTool(createTestSession("/tmp"));
		expect(tool.approval({ action: "capture_web" })).toBe("write");
		expect(tool.approval({ action: "capture_desktop" })).toBe("write");
		expect(tool.approval({ action: "capture_android" })).toBe("write");
		expect(tool.approval({ action: "capture_web_states" })).toBe("exec");
	});

	it("captures responsive web viewports + interactive states and auto-binds to replication_ledger", async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "rev-ui-web-"));
		try {
			const session = createTestSession(tmpDir);
			const ledgerTool = new ReplicationLedgerTool(session);

			const shot1440 = path.join(tmpDir, "tmp-shot-1440.png");
			const shot390 = path.join(tmpDir, "tmp-shot-390.png");
			const shotState1 = path.join(tmpDir, "tmp-state-1.png");
			await fs.writeFile(shot1440, MINIMAL_PNG);
			await fs.writeFile(shot390, MINIMAL_PNG);
			await fs.writeFile(shotState1, MINIMAL_PNG);

			const openTabs = new Set<string>();
			let runCall = 0;
			const browserRunner: BrowserReverseRunner = {
				getTab(name) {
					return openTabs.has(name) ? { name, state: "alive", url: "https://app.example.com/login" } : undefined;
				},
				async openTab(name, url) {
					openTabs.add(name);
					return { name, url };
				},
				async runInTab(_name, _opts) {
					runCall++;
					if (runCall === 1) {
						return {
							returnValue: {
								url: "https://app.example.com/login",
								title: "Sign In",
								captures: [
									{
										width: 1440,
										height: 900,
										screenshotPath: shot1440,
										dom: {
											tokens: { fonts: ["Inter"], textColors: ["#111827"], bgColors: ["#ffffff"] },
											layout: {
												landmarks: [
													{ tag: "main", label: "Sign In", box: { x: 0, y: 0, w: 1440, h: 900 } },
												],
												controls: [
													{ tag: "button", label: "Sign in", box: { x: 400, y: 300, w: 120, h: 40 } },
												],
											},
											assets: { stylesheets: ["/app.css"], scripts: ["/app.js"] },
										},
									},
									{
										width: 390,
										height: 900,
										screenshotPath: shot390,
										dom: {
											tokens: { fonts: ["Inter"] },
											layout: { landmarks: [], controls: [{ tag: "button", label: "Sign in" }] },
											assets: { stylesheets: [], scripts: [] },
										},
									},
								],
							},
						};
					}
					return {
						returnValue: {
							url: "https://app.example.com/login",
							triggerCount: 1,
							states: [
								{
									index: 1,
									trigger_label: "Region selector",
									trigger_selector: '[data-rev-state-trigger="rev-state-trigger-0"]',
									screenshotPath: shotState1,
									changes: { expanded_changed: true, dialog_delta: 1 },
								},
							],
						},
					};
				},
			};

			const upsertRes = await ledgerTool.execute("u1", {
				action: "upsert",
				items: [
					{
						feature: "auth.login",
						layer: "ui_surface",
						title: "Login page",
						target: "/login",
						required_cases: ["happy_path", "state_transition"],
					},
				],
			});
			const itemId = upsertRes.details.ledger!.items[0]!.id;

			const tool = new UiSurfaceCaptureTool(session, { browserRunner });
			const webRes = await tool.execute("c1", {
				action: "capture_web",
				surface_id: "login-page",
				url: "https://app.example.com/login",
				widths: [1440, 390],
				feature: "auth.login",
				bind_item_id: itemId,
				case_kind: "happy_path",
			});

			expect(webRes.details.viewports?.length).toBe(2);
			expect(webRes.details.evidence_id).toBeDefined();
			expect(webRes.details.bound_item_id).toBe(itemId);
			expect(webRes.details.created_files).toContain(
				path.join(".reverse", "blueprint", "ui", "login-page", "viewport-1440.png"),
			);
			expect(webRes.details.created_files).toContain(
				path.join(".reverse", "blueprint", "ui", "login-page", "viewport-390.png"),
			);
			expect(webRes.details.created_files).toContain(
				path.join(".reverse", "blueprint", "ui", "login-page", "tokens.json"),
			);
			expect(webRes.details.created_files).toContain(
				path.join(".reverse", "blueprint", "ui", "login-page", "layout.json"),
			);

			const statesRes = await tool.execute("c2", {
				action: "capture_web_states",
				surface_id: "login-page",
				feature: "auth.login",
				bind_item_id: itemId,
				case_kind: "state_transition",
			});
			expect(statesRes.details.states?.length).toBe(1);
			expect(statesRes.details.created_files).toContain(
				path.join(".reverse", "blueprint", "ui", "login-page", "states", "state-1.png"),
			);
			expect(statesRes.details.created_files).toContain(
				path.join(".reverse", "blueprint", "ui", "login-page", "states", "states.json"),
			);

			const evalRes = await ledgerTool.execute("e1", { action: "evaluate" });
			expect(evalRes.details.evaluation?.items[0]?.status).toBe("complete");

			const store = new EvidenceStore({ repositoryRoot: tmpDir });
			const facts = await store.getAllRecords();
			expect(facts.length).toBe(2);
		} finally {
			await removeWithRetries(tmpDir);
		}
	});

	it("captures desktop AX tree and Android UIAutomator hierarchy with secret redaction and failure checks", async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "rev-ui-native-"));
		try {
			const session = createTestSession(tmpDir);

			// Desktop capture
			const desktopRunner: DesktopSurfaceRunner = {
				async captureWindow() {
					return {
						window: { id: "win-42", app: "OfficialApp", title: "Settings" },
						screenshotBytes: MINIMAL_PNG,
						axTree: [
							'- window "Settings" [ref=e1]',
							'  - textfield "API Key" [ref=e2]: "sk-a1b2c3d4e5f6g7h8"',
							'  - button "Save" [ref=e3]',
						].join("\n"),
					};
				},
			};

			// Android capture
			const adbRunner: AdbRunner = async (_bin, args) => {
				if (args[0] === "devices") {
					return {
						stdout: Buffer.from("List of devices attached\nemulator-5554\tdevice\n"),
						stderr: "",
						exitCode: 0,
						outputBytes: 48,
						truncated: false,
						timedOut: false,
						killedOnOverflow: false,
					};
				}
				if (args.includes("screencap")) {
					return {
						stdout: MINIMAL_PNG,
						stderr: "",
						exitCode: 0,
						outputBytes: MINIMAL_PNG.byteLength,
						truncated: false,
						timedOut: false,
						killedOnOverflow: false,
					};
				}
				if (args.includes("uiautomator")) {
					const xml =
						'<?xml version="1.0"?><hierarchy><node class="android.widget.Button" resource-id="com.app:id/pay_btn" text="Pay Now" bounds="[10,20][200,80]" clickable="true" enabled="true"/></hierarchy>';
					return {
						stdout: Buffer.from(xml),
						stderr: "",
						exitCode: 0,
						outputBytes: xml.length,
						truncated: false,
						timedOut: false,
						killedOnOverflow: false,
					};
				}
				return {
					stdout: Buffer.from("  mCurrentFocus=Window{1234 u0 com.app/.CheckoutActivity}\n"),
					stderr: "",
					exitCode: 0,
					outputBytes: 60,
					truncated: false,
					timedOut: false,
					killedOnOverflow: false,
				};
			};

			const tool = new UiSurfaceCaptureTool(session, {
				desktopRunner,
				adbRunner,
				which: cmd => (cmd === "adb" ? "/usr/local/bin/adb" : null),
			});

			const deskRes = await tool.execute("d1", {
				action: "capture_desktop",
				surface_id: "settings-win",
				app: "OfficialApp",
			});
			expect(deskRes.details.control_count).toBe(3);
			const deskTreeRaw = await fs.readFile(
				path.join(tmpDir, ".reverse/blueprint/ui/settings-win/ui-tree.json"),
				"utf8",
			);
			expect(deskTreeRaw).not.toContain("sk-a1b2c3d4e5f6g7h8");
			expect(deskTreeRaw).toContain("Save");

			const androidRes = await tool.execute("a1", {
				action: "capture_android",
				surface_id: "checkout-screen",
			});
			expect(androidRes.details.serial).toBe("emulator-5554");
			expect(androidRes.details.activity).toBe("com.app/.CheckoutActivity");
			expect(androidRes.details.control_count).toBe(1);

			// Parser unit sanity
			expect(parseAxTreeLines('- button "OK" [ref=e9]')[0]?.role).toBe("button");
			expect(parseAndroidUiHierarchyXml('<node class="android.widget.TextView" text="Hi"/>')[0]?.text).toBe("Hi");

			// Failure path: missing adb
			const noAdbTool = new UiSurfaceCaptureTool(session, { which: () => null });
			await expect(
				noAdbTool.execute("a2", { action: "capture_android", surface_id: "missing-adb" }),
			).rejects.toThrow("Missing required 'adb'");
		} finally {
			await removeWithRetries(tmpDir);
		}
	});
});
