import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "bun:test";
import { checkReverseTools } from "../src/cli/setup-reverse";
import { getMcpService } from "../src/extensibility/mcp-service-catalog";
import { getReverseInstallPlan } from "../src/extensibility/reverse-tool-install";
import {
	ZWORD_MCP_SERVER_NAME,
	ZWORD_PATCH_ID,
	ZWORD_SOURCE_COMMIT,
	applyZwordSourcePatches,
	checkRustCompatibility,
	getZwordInstallDir,
	getZwordMcpServer,
	inspectZwordMcp,
	installZwordMcp,
} from "../src/extensibility/zword-mcp-install";
import type { HostedMCPConnection } from "../src/mcp/client";
import { readMCPConfigFile, writeMCPConfigFile } from "../src/mcp/config-writer";
import type {
	MCPServerConfig,
	MCPStdioServerConfig,
	MCPToolCallResult,
	MCPToolDefinition,
	MCPTransport,
} from "../src/mcp/types";

function createMockConnection(name: string, config: MCPServerConfig): HostedMCPConnection {
	const transport: MCPTransport = {
		connected: true,
		request: async <T = unknown>() => ({}) as T,
		notify: async () => {},
		close: async () => {},
	};
	return {
		name,
		config,
		transport,
		serverInfo: { name: "zword-mcp", version: "0.1.0" },
		capabilities: { tools: {} },
	} as unknown as HostedMCPConnection;
}

const mockCompactTools: MCPToolDefinition[] = [
	{ name: "import_artifact", description: "Import artifact", inputSchema: { type: "object" } },
	{ name: "inspect_artifact", description: "Inspect artifact", inputSchema: { type: "object" } },
	{ name: "find_function", description: "Find function", inputSchema: { type: "object" } },
	{ name: "decompile", description: "Decompile", inputSchema: { type: "object" } },
	{ name: "list_store", description: "List store", inputSchema: { type: "object" } },
	{ name: "discover_tools", description: "Discover tools", inputSchema: { type: "object" } },
	{ name: "invoke_read_tool", description: "Invoke read tool", inputSchema: { type: "object" } },
];

const mockListStoreSuccess: MCPToolCallResult = {
	content: [{ type: "text", text: JSON.stringify({ status: "ok", binaries: [] }) }],
};

describe("zword MCP probe and Rust compatibility", () => {
	let tmpDir: string;

	beforeEach(async () => {
		tmpDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "zword-probe-"));
	});

	afterEach(async () => {
		await fs.promises.rm(tmpDir, { recursive: true, force: true }).catch(() => {});
	});

	it("returns installed: false when absent and isolates synthetic which", () => {
		const res = inspectZwordMcp({
			installDir: tmpDir,
			which: () => null,
		});
		expect(res.installed).toBe(false);
		expect(res.mcpBinaryPath).toBeNull();
		expect(res.source).toBeNull();
	});

	it("detects managed zword-mcp binary in <installDir>/bin", async () => {
		const ext = process.platform === "win32" ? ".exe" : "";
		const binDir = path.join(tmpDir, "bin");
		const mcpBin = path.join(binDir, `zword-mcp${ext}`);
		const cliBin = path.join(binDir, `zword${ext}`);
		await fs.promises.mkdir(binDir, { recursive: true });
		await fs.promises.writeFile(mcpBin, "stub", { mode: 0o755 });
		await fs.promises.writeFile(cliBin, "stub", { mode: 0o755 });

		const res = inspectZwordMcp({ installDir: tmpDir, which: () => null });
		expect(res.installed).toBe(true);
		expect(res.source).toBe("managed");
		expect(res.mcpBinaryPath).toBe(mcpBin);
		expect(res.cliBinaryPath).toBe(cliBin);
	});

	it("validates Rust >= 1.98 compatibility", () => {
		expect(checkRustCompatibility("rustc 1.98.0 (000000000 2026-01-01)").compatible).toBe(true);
		expect(checkRustCompatibility("rustc 1.102.0-nightly (f5cedb83a 2026-11-07)").compatible).toBe(true);
		expect(checkRustCompatibility("rustc 1.97.1 (000000000 2025-12-01)").compatible).toBe(false);
		expect(checkRustCompatibility("not-a-version").compatible).toBe(false);
	});

	it("generates compact stdio server config with unified store, stateDir, and import-root", () => {
		const defaultServer = getZwordMcpServer({
			agentDir: tmpDir,
			binaryPath: "/opt/zword/bin/zword-mcp",
			importRoot: "/samples",
		});
		expect(defaultServer.type).toBe("stdio");
		expect(defaultServer.command).toBe("/opt/zword/bin/zword-mcp");
		expect(defaultServer.args).toEqual([
			"--store",
			path.join(tmpDir, "tools", "zword-mcp", "store"),
			"--import-root",
			"/samples",
			"--tools",
			"compact",
		]);
		expect(defaultServer.env).toEqual({
			ZWORD_STATE_DIR: path.join(tmpDir, "tools", "zword-mcp", "state"),
		});

		const customServer = getZwordMcpServer({
			agentDir: tmpDir,
			binaryPath: "/opt/zword/bin/zword-mcp",
			importRoot: "/samples",
			stateDir: "/opt/zword/state",
		});
		expect(customServer.env).toEqual({ ZWORD_STATE_DIR: "/opt/zword/state" });
	});

	it("applies Windows ancestor-ACL patch cleanly and rejects mismatched anchors", () => {
		const srcDir = path.join(tmpDir, "zword-src");
		const trustFile = path.join(srcDir, "src", "windows_path_trust.rs");
		fs.mkdirSync(path.dirname(trustFile), { recursive: true });
		fs.writeFileSync(
			trustFile,
			[
				"    fn trusted_acl(file: &File, rule: Rule, trusted: &[Vec<u8>]) -> Result<()> {",
				"        let mut owner: PSID = std::ptr::null_mut();",
				"    }",
				"                Err(error) if error.kind() == ErrorKind::NotFound => {",
				"                    let parent = held",
				"                        .last_mut()",
				'                        .context("generated output drive root is missing")?;',
				"                    trusted_acl(&parent._file, Rule::OutputDirectory, &trusted).with_context(",
				"                        || {",
				"                            format!(",
				'                                "generated output parent {} permits untrusted child creation",',
				"                                parent.path.display()",
				"                            )",
				"                        },",
				"                    )?;",
				"                    parent.rule = Rule::OutputDirectory;",
				"                    break;",
				"                }",
				"    pub fn preflight_confidential_directory(path: &Path) -> Result<()> {",
				"        let (path, pin) = preflight_output_directory(path)?;",
				"        let nearest = pin",
				"            .held",
				"            .last()",
				'            .context("confidential directory drive root is missing")?;',
				"        if nearest.path != path {",
				"            trusted_acl(&nearest._file, Rule::FutureChildMutation, &pin.trusted).with_context(",
				'                || format!("confidential directory parent {}", nearest.path.display()),',
				"            )?;",
				"        }",
				"        Ok(())",
				"    }",
				"",
				"    pub fn admit_or_protect_empty_confidential_directory(path: &Path) -> Result<()> {",
				"        preflight_confidential_directory(path)?;",
				"        let pin = OutputDirectoryPin::new(path)?;",
				"        let trusted = trusted_sids()?;",
				"        let current = open(pin.path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;",
				"        if trusted_acl(&current, Rule::ConfidentialDirectory, &trusted).is_ok() {",
				"            return pin.verify();",
				"        }",
				"        ensure!(",
				"            fs::read_dir(pin.path())?.next().is_none(),",
				'            "nonempty confidential directory has a public ACL; move it to an owner-only location"',
				"        );",
				"        let mut options = OpenOptions::new();",
				"        options",
				"            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)",
				"            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)",
				"            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);",
				"        let mutator = options.open(pin.path())?;",
				"        ensure!(",
				"            identity(&mutator)? == identity(&current)?,",
				'            "confidential directory changed during ACL repair"',
				"        );",
				"        ensure!(",
				"            mutator.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,",
				'            "confidential directory uses a reparse point"',
				"        );",
				"        ensure!(",
				"            fs::read_dir(pin.path())?.next().is_none(),",
				'            "confidential directory gained entries before ACL repair"',
				"        );",
				"        let mut storage = vec![0_usize; 128];",
				"        let acl = storage.as_mut_ptr().cast::<ACL>();",
				"        let bytes = (storage.len() * std::mem::size_of::<usize>()) as u32;",
				"        ensure!(",
				"            unsafe { InitializeAcl(acl, bytes, ACL_REVISION) } != 0,",
				'            "cannot initialize private directory access list"',
				"        );",
				"        for sid in trusted.iter().take(3) {",
				"            let mut aligned = vec![0_usize; sid.len().div_ceil(std::mem::size_of::<usize>())];",
				"            unsafe {",
				"                std::ptr::copy_nonoverlapping(",
				"                    sid.as_ptr(),",
				"                    aligned.as_mut_ptr().cast::<u8>(),",
				"                    sid.len(),",
				"                )",
				"            };",
				"            ensure!(",
				"                unsafe {",
				"                    AddAccessAllowedAceEx(",
				"                        acl,",
				"                        ACL_REVISION,",
				"                        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,",
				"                        FILE_ALL_ACCESS,",
				"                        aligned.as_mut_ptr().cast(),",
				"                    )",
				"                } != 0,",
				'                "cannot add trusted directory principal"',
				"            );",
				"        }",
				"        let status = unsafe {",
				"            SetSecurityInfo(",
				"                mutator.as_raw_handle().cast(),",
				"                SE_FILE_OBJECT,",
				"                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,",
				"                std::ptr::null_mut(),",
				"                std::ptr::null_mut(),",
				"                acl,",
				"                std::ptr::null(),",
				"            )",
				"        };",
				"        ensure!(",
				"            status == 0,",
				'            "cannot protect directory access list ({status})"',
				"        );",
				"        trusted_acl(&mutator, Rule::ConfidentialDirectory, &trusted)?;",
				"        ensure!(",
				"            fs::read_dir(pin.path())?.next().is_none(),",
				'            "confidential directory gained entries during ACL repair"',
				"        );",
				"        pin.verify()",
				"    }",
			].join("\n"),
		);

		expect(applyZwordSourcePatches(srcDir)).toEqual([ZWORD_PATCH_ID]);
		const patched = fs.readFileSync(trustFile, "utf-8");
		expect(patched).toContain("ZWORD_WINDOWS_STRICT_ANCESTOR_ACL");
		expect(patched).toContain("protect_empty_confidential_directory_acl");

		fs.writeFileSync(trustFile, "// unexpected upstream layout\n");
		expect(() => applyZwordSourcePatches(srcDir)).toThrow(/missing anchor/i);
	});
});
describe("installZwordMcp lifecycle and setup integration", () => {
	let agentDir: string;
	let projectDir: string;
	let sourceDir: string;

	beforeEach(async () => {
		agentDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "rev-zword-agent-"));
		projectDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "rev-zword-proj-"));
		sourceDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "rev-zword-src-"));
		await fs.promises.writeFile(path.join(sourceDir, "Cargo.toml"), '[package]\nname = "zword"\nversion = "0.1.0"\n');
	});

	afterEach(async () => {
		await fs.promises.rm(agentDir, { recursive: true, force: true }).catch(() => {});
		await fs.promises.rm(projectDir, { recursive: true, force: true }).catch(() => {});
		await fs.promises.rm(sourceDir, { recursive: true, force: true }).catch(() => {});
	});

	it("refuses installation when zword is disabled in mcp.json", async () => {
		await writeMCPConfigFile(path.join(agentDir, "mcp.json"), {
			mcpServers: {},
			disabledServers: [ZWORD_MCP_SERVER_NAME],
		});

		await expect(
			installZwordMcp({
				cwd: projectDir,
				agentDir,
				sourceDir,
			}),
		).rejects.toThrow(/disabled/i);
	});

	it("builds from source, verifies MCP handshake + list_store, and persists mcp.json", async () => {
		const ext = process.platform === "win32" ? ".exe" : "";
		const recordedCalls: Array<{ cmd: string; args: string[]; commit?: string }> = [];

		const result = await installZwordMcp({
			cwd: projectDir,
			agentDir,
			sourceDir,
			cargoPath: "/mock/cargo",
			rustcPath: "/mock/rustc",
			which: () => null,
			execCommand: async (cmd, args, opts) => {
				recordedCalls.push({ cmd, args, commit: opts?.env?.ZWORD_BUILD_COMMIT });
				if (cmd === "/mock/rustc") {
					return { exitCode: 0, stdout: "rustc 1.102.0-nightly (f5cedb83a 2026-11-07)", stderr: "" };
				}
				if (cmd === "/mock/cargo" && args[0] === "--version") {
					return { exitCode: 0, stdout: "cargo 1.102.0-nightly", stderr: "" };
				}
				if (cmd === "/mock/cargo" && args[0] === "build") {
					const targetDir = opts?.env?.CARGO_TARGET_DIR;
					if (!targetDir) throw new Error("CARGO_TARGET_DIR missing");
					const releaseDir = path.join(targetDir, "release");
					await fs.promises.mkdir(releaseDir, { recursive: true });
					await fs.promises.writeFile(path.join(releaseDir, `zword-mcp${ext}`), "bin", { mode: 0o755 });
					await fs.promises.writeFile(path.join(releaseDir, `zword${ext}`), "bin", { mode: 0o755 });
					return { exitCode: 0, stdout: "Finished release", stderr: "" };
				}
				return { exitCode: 1, stdout: "", stderr: `unexpected command ${cmd}` };
			},
			mcpConnect: async (name, config) => createMockConnection(name, config),
			mcpListTools: async () => mockCompactTools,
			mcpCallTool: async (_conn, toolName) => {
				expect(toolName).toBe("list_store");
				return mockListStoreSuccess;
			},
			mcpDisconnect: async () => {},
		});

		expect(result.installed).toBe(true);
		expect(result.serverName).toBe("zword");
		expect(result.tools).toContain("discover_tools");
		expect(result.tools).toContain("decompile");

		const buildCall = recordedCalls.find(c => c.cmd === "/mock/cargo" && c.args[0] === "build");
		expect(buildCall?.args).toEqual(["build", "--locked", "--release", "--bin", "zword", "--bin", "zword-mcp"]);
		expect(buildCall?.commit).toBe(ZWORD_SOURCE_COMMIT);

		const installDir = getZwordInstallDir(agentDir);
		expect(fs.existsSync(path.join(installDir, "bin", `zword-mcp${ext}`))).toBe(true);
		expect(fs.existsSync(path.join(installDir, "receipt.json"))).toBe(true);

		const saved = await readMCPConfigFile(path.join(agentDir, "mcp.json"));
		const savedServer = saved.mcpServers?.zword as MCPStdioServerConfig | undefined;
		expect(savedServer?.command).toBe(path.join(installDir, "bin", `zword-mcp${ext}`));
		expect(savedServer?.args).toContain("--tools");
		expect(savedServer?.args).toContain("compact");
	});

	it("does not persist mcp.json when list_store verification fails", async () => {
		const ext = process.platform === "win32" ? ".exe" : "";
		const binDir = path.join(getZwordInstallDir(agentDir), "bin");
		await fs.promises.mkdir(binDir, { recursive: true });
		await fs.promises.writeFile(path.join(binDir, `zword-mcp${ext}`), "bin", { mode: 0o755 });

		await expect(
			installZwordMcp({
				cwd: projectDir,
				agentDir,
				which: () => null,
				mcpConnect: async (name, config) => createMockConnection(name, config),
				mcpListTools: async () => mockCompactTools,
				mcpCallTool: async () => ({
					isError: true,
					content: [{ type: "text", text: JSON.stringify({ status: "error", error: "store ACL rejected" }) }],
				}),
				mcpDisconnect: async () => {},
			}),
		).rejects.toThrow(/verification failed/i);

		const saved = await readMCPConfigFile(path.join(agentDir, "mcp.json"));
		expect(saved.mcpServers?.zword).toBeUndefined();
	});

	it("integrates with checkReverseTools and getReverseInstallPlan", async () => {
		const which = (cmd: string) =>
			({ strings: "/usr/bin/strings", file: "/usr/bin/file", cargo: "/usr/bin/cargo", rustc: "/usr/bin/rustc" })[
				cmd
			] ?? null;

		const reportMissing = checkReverseTools({
			platform: "linux",
			which,
			agentDir,
			cwd: projectDir,
			readMcpConfig: () => null,
		});
		const zwordMissing = reportMissing.services.find(s => s.id === "zword-mcp");
		expect(zwordMissing).toBeDefined();
		expect(zwordMissing?.installer).toBe("zword-mcp");
		expect(zwordMissing?.installed).toBe(false);
		expect(zwordMissing?.prerequisitesReady).toBe(true);
		expect(zwordMissing?.ready).toBe(false);

		const plan = getReverseInstallPlan(zwordMissing!, {
			platform: "linux",
			which,
			agentDir,
			cwd: projectDir,
			report: reportMissing,
		});
		expect(plan.canInstall).toBe(true);
		expect(plan.steps.some(s => s.id === "zword-mcp" && s.installer === "zword-mcp")).toBe(true);

		const catalogEntry = getMcpService("zword-mcp");
		expect(catalogEntry?.serverName).toBe("zword");
	});
});
