import { describe, expect, it } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { Settings } from "@reverse/coding-agent/config/settings";
import { EvidenceStore } from "@reverse/coding-agent/evidence/store";
import {
	ReplicationLedgerTool,
	ReverseWorkspaceTool,
	type ToolSession,
} from "@reverse/coding-agent/tools";
import { BUILTIN_TOOL_NAMES, normalizeToolName } from "@reverse/coding-agent/tools/builtin-names";
import { resolveTargetReverseSkills } from "@reverse/coding-agent/task/structured-subagent";
import { removeWithRetries } from "@reverse/utils";

function createTestSession(cwd: string): ToolSession {
	return {
		cwd,
		hasUI: false,
		getSessionFile: () => null,
		getSessionSpawns: () => "*",
		settings: Settings.isolated({ "tools.xdev": false }),
	};
}

describe("ReplicationLedgerTool & Blueprint Export", () => {
	it("registers replication_ledger in built-in names and normalizes aliases", () => {
		expect(BUILTIN_TOOL_NAMES).toContain("replication_ledger");
		expect(normalizeToolName("replication-ledger")).toBe("replication_ledger");
		expect(normalizeToolName("blueprint_ledger")).toBe("replication_ledger");

		const tool = new ReplicationLedgerTool(createTestSession("/tmp"));
		expect(tool.approval({ action: "show" })).toBe("read");
		expect(tool.approval({ action: "evaluate" })).toBe("read");
		expect(tool.approval({ action: "upsert" })).toBe("write");
		expect(tool.approval({ action: "bind" })).toBe("write");
		expect(tool.approval({ action: "export" })).toBe("write");

		expect(resolveTargetReverseSkills("收集该软件的完整复刻蓝图证据")).toContain("replication-blueprint");
	});

	it("tracks multi-layer evidence completeness, redacts secrets, and exports a self-contained blueprint", async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "rev-blueprint-happy-"));
		try {
			const session = createTestSession(tmpDir);
			const ledgerTool = new ReplicationLedgerTool(session);
			const workspaceTool = new ReverseWorkspaceTool(session);
			const evidenceStore = new EvidenceStore({ repositoryRoot: tmpDir });

			// Prepare sample artifacts on disk
			await fs.mkdir(path.join(tmpDir, "captures"), { recursive: true });
			const screenshotRel = "captures/login-screen.png";
			const uiTreeRel = "captures/login-ui-tree.json";
			const vectorsRel = "captures/sign-vectors.json";
			await fs.writeFile(path.join(tmpDir, screenshotRel), Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a]));
			await fs.writeFile(path.join(tmpDir, uiTreeRel), JSON.stringify({ role: "window", title: "Login" }));
			await fs.writeFile(path.join(tmpDir, vectorsRel), JSON.stringify([{ input: "abc", sig: "deadbeef" }]));

			// Record real evidence in EvidenceStore (including a secret token that must be redacted on export)
			const uiFact = await evidenceStore.addFact({
				kind: "fact",
				title: "Login screen layout captured",
				sourceTool: "browser_reverse_session",
				locator: "route:/login#1440x900",
				subject: "auth.login",
				assurance: "dynamic_call_observation",
				content: "Captured login screen with email/password inputs and Authorization: Bearer sk-a1b2c3d4e5f6g7h8",
				tags: ["ui", "login"],
			});
			const algoFact = await evidenceStore.addFact({
				kind: "fact",
				title: "Algorithm verify run output",
				sourceTool: "algorithm_verify",
				locator: "captures/sign-vectors.json",
				subject: "auth.login",
				assurance: "algorithm_recovery",
				content: "5/5 vectors matched HMAC-SHA256",
				tags: ["api", "sign"],
			});
			const signHyp = await evidenceStore.addHypothesis({
				kind: "hypothesis",
				claim: "X-Sign uses HMAC-SHA256 over canonical query",
				verificationPlan: "Run algorithm_verify on 5 vectors",
				facts: [algoFact.id],
				subject: "auth.login",
			});
			const signConc = await evidenceStore.verifyHypothesis({
				hypothesisId: signHyp.id,
				method: "algorithm_verify",
				command: "algorithm_verify run --vectors captures/sign-vectors.json",
				result: "5/5 vectors matched",
				conclusion: "X-Sign verified as HMAC-SHA256",
				reproducibility: "5/5",
				status: "verified",
				assurance: "algorithm_recovery",
			});
			await evidenceStore.addUnknown({
				kind: "unknown",
				question: "Does MFA retry lock after 5 or 10 failures?",
				subject: "auth.login",
			});

			// Upsert spec items across UI & Interface layers
			const upsertRes = await ledgerTool.execute("c1", {
				action: "upsert",
				target_name: "OfficialDemo",
				target_version: "1.2.3",
				goal: "Full replication evidence package",
				items: [
					{
						feature: "auth.login",
						layer: "ui_surface",
						target: "route:/login",
						title: "Login page layout and controls",
						required_cases: ["happy_path"],
						min_assurance: "dynamic_call_observation",
						required_artifacts: ["screenshot", "ui_tree"],
					},
					{
						feature: "auth.login",
						layer: "interface_contract",
						target: "POST /api/v1/login",
						title: "Login endpoint request/response and X-Sign algorithm",
						required_cases: ["happy_path"],
						min_assurance: "algorithm_recovery",
						required_artifacts: ["test_vectors"],
					},
				],
			});

			const uiItem = upsertRes.details.items![0];
			const apiItem = upsertRes.details.items![1];

			// Bind evidence + artifacts
			await ledgerTool.execute("c2", {
				action: "bind",
				item_id: uiItem.id,
				case_kind: "happy_path",
				evidence_ids: [uiFact.id],
				artifacts: [
					{ path: screenshotRel, kind: "screenshot" },
					{ path: uiTreeRel, kind: "ui_tree" },
				],
			});
			await ledgerTool.execute("c3", {
				action: "bind",
				item_id: apiItem.id,
				case_kind: "happy_path",
				evidence_ids: [signConc.id],
				artifacts: [{ path: vectorsRel, kind: "test_vectors" }],
			});

			// Evaluate -> 100% readiness
			const evalRes = await ledgerTool.execute("c4", { action: "evaluate" });
			expect(evalRes.details.evaluation?.readiness_percent).toBe(100);
			expect(evalRes.details.evaluation?.complete_items).toBe(2);
			expect(evalRes.details.evaluation?.open_gaps).toHaveLength(0);

			// Export via reverse_workspace(action: "blueprint")
			const exportRes = await workspaceTool.execute("c5", { action: "blueprint" });
			const bp = exportRes.details.blueprint!;
			expect(bp.evaluation.readiness_percent).toBe(100);
			expect(bp.manifest.counts.unknowns_count).toBe(1);

			const blueprintMd = await fs.readFile(path.join(bp.blueprint_dir, "BLUEPRINT.md"), "utf8");
			expect(blueprintMd).toContain("OfficialDemo");
			expect(blueprintMd).toContain("100%");
			expect(blueprintMd).toContain("Does MFA retry lock after 5 or 10 failures?");

			const featureMd = await fs.readFile(path.join(bp.blueprint_dir, "features/auth.login.md"), "utf8");
			expect(featureMd).toContain("POST /api/v1/login");
			expect(featureMd).not.toContain("sk-a1b2c3d4e5f6g7h8");

			const endpointsJson = JSON.parse(
				await fs.readFile(path.join(bp.blueprint_dir, "interfaces/endpoints.json"), "utf8"),
			);
			expect(endpointsJson).toHaveLength(1);
			expect(endpointsJson[0].status).toBe("complete");
		} finally {
			await removeWithRetries(tmpDir);
		}
	});

	it("detects refuted evidence invalidation, unmet assurance gaps, and rejects unknown IDs or path traversal", async () => {
		const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "rev-blueprint-edge-"));
		try {
			const session = createTestSession(tmpDir);
			const ledgerTool = new ReplicationLedgerTool(session);
			const evidenceStore = new EvidenceStore({ repositoryRoot: tmpDir });

			const staticFact = await evidenceStore.addFact({
				kind: "fact",
				title: "Static URL string",
				sourceTool: "javascript_application",
				locator: "renderer.js:42",
				subject: "orders.list",
				assurance: "static_candidate",
				content: "Found POST /api/v1/orders literal",
			});
			const algoObs = await evidenceStore.addFact({
				kind: "fact",
				title: "Cipher hook observation",
				sourceTool: "frida",
				locator: "libcrypto.so+0x1234",
				subject: "orders.list",
				assurance: "algorithm_recovery",
				content: "Observed AES-CBC key schedule on 3 payloads",
			});
			const hyp = await evidenceStore.addHypothesis({
				kind: "hypothesis",
				claim: "Orders use AES-CBC",
				verificationPlan: "Hook cipher",
				facts: [algoObs.id],
				subject: "orders.list",
			});
			const verified = await evidenceStore.verifyHypothesis({
				hypothesisId: hyp.id,
				method: "frida",
				command: "frida -U app",
				result: "AES-CBC observed",
				conclusion: "Orders encrypted with AES-CBC",
				reproducibility: "1/1",
				status: "verified",
				assurance: "algorithm_recovery",
			});

			const upsertRes = await ledgerTool.execute("e1", {
				action: "upsert",
				items: [
					{
						feature: "orders.list",
						layer: "interface_contract",
						target: "POST /api/v1/orders",
						title: "Orders payload encryption",
						required_cases: ["happy_path", "error_or_deny"],
						min_assurance: "algorithm_recovery",
					},
				],
			});
			const itemId = upsertRes.details.items![0].id;

			// Reject unknown evidence ID and path traversal
			await expect(
				ledgerTool.execute("e2", {
					action: "bind",
					item_id: itemId,
					case_kind: "happy_path",
					evidence_ids: ["ev_nonexistent"],
				}),
			).rejects.toThrow(/unknown evidence ID/i);

			await expect(
				ledgerTool.execute("e3", {
					action: "bind",
					item_id: itemId,
					case_kind: "happy_path",
					artifact_paths: ["../outside.png"],
				}),
			).rejects.toThrow(/Path traversal/i);

			// Bind static_candidate to algorithm_recovery item -> partial with unmet assurance + missing error_or_deny
			const bindStatic = await ledgerTool.execute("e4", {
				action: "bind",
				item_id: itemId,
				case_kind: "happy_path",
				evidence_ids: [staticFact.id],
			});
			const evalStatic = bindStatic.details.evaluation!.items[0];
			expect(evalStatic.status).toBe("partial");
			expect(evalStatic.unmet_assurance_cases).toContain("happy_path");
			expect(evalStatic.missing_cases).toContain("error_or_deny");

			// Bind verified conclusion, then refute it -> status must become invalidated
			await ledgerTool.execute("e5", {
				action: "bind",
				item_id: itemId,
				case_kind: "happy_path",
				evidence_ids: [verified.id],
			});
			await evidenceStore.verifyHypothesis({
				hypothesisId: hyp.id,
				method: "frida",
				command: "frida -U app",
				result: "Observed ChaCha20 instead of AES-CBC",
				conclusion: "Previous AES-CBC hypothesis refuted",
				reproducibility: "3/3",
				status: "refuted",
				invalidatesConclusions: [verified.id],
			});

			const evalAfterRefute = await ledgerTool.execute("e6", { action: "evaluate" });
			expect(evalAfterRefute.details.evaluation?.invalidated_items).toBe(1);
			expect(evalAfterRefute.details.evaluation?.items[0].status).toBe("invalidated");
			expect(evalAfterRefute.details.evaluation?.items[0].invalidated_evidence_ids).toContain(verified.id);
			// Derive bootstraps spec items from existing EvidenceStore without duplicating existing IDs
			const deriveRes = await ledgerTool.execute("e7", { action: "derive" });
			expect(deriveRes.details.added_count).toBeGreaterThan(0);
		} finally {
			await removeWithRetries(tmpDir);
		}
	});
});
