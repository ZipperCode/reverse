/**
 * Managed zword MCP Installer
 *
 * Provides isolated, per-profile installation and configuration of sai2fast/zword
 * (`zword` and `zword-mcp`) into `<agentDir>/tools/zword-mcp/bin` without modifying
 * global Cargo or project dependencies.
 *
 * Upstream: https://github.com/sai2fast/zword (Apache-2.0)
 */
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { $which, getAgentDir, getMCPConfigPath, WhichCachePolicy, type WhichOptions } from "@reverse/utils";
import { extractArchive } from "@reverse/utils/ar";
import { callTool, connectToServer, disconnectServer, listTools } from "../mcp/client";
import { addMCPServer, readMCPConfigFile } from "../mcp/config-writer";
import type { MCPServerConfig, MCPServerConnection, MCPStdioServerConfig } from "../mcp/types";
import { isServerConfigIdentical } from "./native-mcp-install";
import type { SkillRequirementWhich } from "./skill-requirements";
import type { SkillToolPlatform } from "./skill-tool-catalog";
import { runSubprocess } from "./triton-source-install";

/** Canonical MCP server key under `mcpServers`. */
export const ZWORD_MCP_SERVER_NAME = "zword";

/** Subdirectory name within agent tools directory. */
export const ZWORD_TOOLS_SUBDIR = "zword-mcp";

/** Pinned upstream source metadata (Apache-2.0). */
export const ZWORD_UPSTREAM_URL = "https://github.com/sai2fast/zword";
export const ZWORD_DOCS_URL = "https://github.com/sai2fast/zword/blob/main/docs/agent-workflow.md";
export const ZWORD_LICENSE = "Apache-2.0";
export const ZWORD_SOURCE_COMMIT = "13399e63690f8a15fdede1657a841b2aa420dcf6";
export const ZWORD_SOURCE_TAR_URL = `https://github.com/sai2fast/zword/archive/${ZWORD_SOURCE_COMMIT}.tar.gz`;
export const ZWORD_SOURCE_TAR_SHA256 = "b984cfd0f89205d0b9471fe76320926a2f0e0e11e1145a44f5338b5ab3d6006c";
export const ZWORD_MIN_RUST_VERSION = { major: 1, minor: 98, patch: 0 } as const;
export const ZWORD_PATCH_ID = "windows-skip-ancestor-acl";

const MAX_ZWORD_ARCHIVE_BYTES = 128 * 1024 * 1024;
const DEFAULT_DOWNLOAD_TIMEOUT_MS = 180_000;
const DEFAULT_BUILD_TIMEOUT_MS = 1_800_000;

function normalizePlatform(platform?: SkillToolPlatform | NodeJS.Platform): SkillToolPlatform {
	const raw = platform ?? process.platform;
	return raw === "darwin" || raw === "win32" ? raw : "linux";
}

function isExecutableFile(filePath: string, platform: SkillToolPlatform): boolean {
	try {
		if (!filePath || !fs.existsSync(filePath)) return false;
		const stat = fs.statSync(filePath);
		if (!stat.isFile()) return false;
		if (platform === "win32") return true;
		fs.accessSync(filePath, fs.constants.X_OK);
		return true;
	} catch {
		return false;
	}
}

/**
 * Resolve the managed installation directory for zword MCP.
 * Defaults to `path.join(agentDir ?? getAgentDir(), "tools", "zword-mcp")`.
 */
export function getZwordInstallDir(agentDir?: string): string {
	const base = agentDir ?? getAgentDir();
	return path.join(base, "tools", ZWORD_TOOLS_SUBDIR);
}

/**
 * Resolve the private on-disk store directory for zword-mcp inside reverse's
 * managed tool directory (`<agentDir>/tools/zword-mcp/store`), unless overridden
 * by `options.storeDir` or `ZWORD_STORE_DIR`.
 */
export function getZwordStoreDir(options?: {
	agentDir?: string;
	storeDir?: string;
	platform?: SkillToolPlatform | NodeJS.Platform;
	env?: Record<string, string | undefined>;
}): string {
	if (options?.storeDir) return options.storeDir;
	const envStore = options?.env?.ZWORD_STORE_DIR ?? (options?.env ? undefined : process.env.ZWORD_STORE_DIR);
	if (envStore) return envStore;
	const effectiveAgentDir =
		options?.agentDir ??
		options?.env?.REVERSE_CODING_AGENT_DIR ??
		(options?.env ? undefined : process.env.REVERSE_CODING_AGENT_DIR) ??
		getAgentDir();
	return path.join(getZwordInstallDir(effectiveAgentDir), "store");
}

/**
 * Resolve the private trust/state directory (`ZWORD_STATE_DIR`) for zword-mcp
 * inside reverse's managed tool directory (`<agentDir>/tools/zword-mcp/state`),
 * unless overridden by `options.stateDir` or `ZWORD_STATE_DIR`.
 */
export function getZwordStateDir(options?: {
	agentDir?: string;
	stateDir?: string;
	env?: Record<string, string | undefined>;
}): string {
	if (options?.stateDir?.trim()) return options.stateDir.trim();
	const envState = options?.env?.ZWORD_STATE_DIR ?? (options?.env ? undefined : process.env.ZWORD_STATE_DIR);
	if (envState?.trim()) return envState.trim();
	const effectiveAgentDir =
		options?.agentDir ??
		options?.env?.REVERSE_CODING_AGENT_DIR ??
		(options?.env ? undefined : process.env.REVERSE_CODING_AGENT_DIR) ??
		getAgentDir();
	return path.join(getZwordInstallDir(effectiveAgentDir), "state");
}

export interface ZwordMcpInspection {
	installed: boolean;
	installDir: string;
	binDir: string;
	mcpBinaryPath: string | null;
	cliBinaryPath: string | null;
	storeDir: string;
	source: "managed" | "env" | "path" | null;
}

export interface InspectZwordMcpOptions {
	agentDir?: string;
	installDir?: string;
	storeDir?: string;
	platform?: SkillToolPlatform | NodeJS.Platform;
	env?: Record<string, string | undefined>;
	which?: SkillRequirementWhich;
}

/**
 * Synchronous, filesystem-only probe for zword-mcp installation.
 * Never executes subprocesses or initiates network requests.
 */
export function inspectZwordMcp(options?: InspectZwordMcpOptions): ZwordMcpInspection {
	const platform = normalizePlatform(options?.platform);
	const whichFn = options?.which ?? $which;
	const isSyntheticWhich = options?.which !== undefined && options.which !== $which;
	const env = options?.env ?? (isSyntheticWhich ? {} : process.env);
	const effectiveAgentDir = options?.agentDir ?? env.REVERSE_CODING_AGENT_DIR ?? getAgentDir();
	const installDir = options?.installDir ?? getZwordInstallDir(effectiveAgentDir);
	const binDir = path.join(installDir, "bin");
	const storeDir = getZwordStoreDir({
		agentDir: options?.agentDir ?? env.REVERSE_CODING_AGENT_DIR,
		storeDir: options?.storeDir,
		platform,
		env,
	});
	const ext = platform === "win32" ? ".exe" : "";
	const checkManaged = Boolean(
		options?.installDir || options?.agentDir || env.REVERSE_CODING_AGENT_DIR || !isSyntheticWhich,
	);

	const managedMcp = path.join(binDir, `zword-mcp${ext}`);
	const managedCli = path.join(binDir, `zword${ext}`);
	if (checkManaged && isExecutableFile(managedMcp, platform)) {
		return {
			installed: true,
			installDir,
			binDir,
			mcpBinaryPath: managedMcp,
			cliBinaryPath: isExecutableFile(managedCli, platform) ? managedCli : null,
			storeDir,
			source: "managed",
		};
	}

	const envMcp = env.ZWORD_MCP_PATH ?? env.ZWORD_MCP_BIN;
	if (envMcp && isExecutableFile(envMcp, platform)) {
		const siblingCli = path.join(path.dirname(envMcp), `zword${ext}`);
		return {
			installed: true,
			installDir,
			binDir,
			mcpBinaryPath: envMcp,
			cliBinaryPath: isExecutableFile(siblingCli, platform) ? siblingCli : null,
			storeDir,
			source: "env",
		};
	}

	if (!isSyntheticWhich) {
		const cargoBinDir =
			platform === "win32"
				? path.win32.join(env.USERPROFILE ?? os.homedir(), ".cargo", "bin")
				: path.posix.join(env.HOME ?? os.homedir(), ".cargo", "bin");
		const searchParts = [env.PATH ?? "", cargoBinDir].filter(Boolean);
		const whichOpts: WhichOptions = {
			cache: WhichCachePolicy.Bypass,
			requireAbsolutePaths: true,
			...(searchParts.length > 0 ? { PATH: searchParts.join(platform === "win32" ? ";" : path.delimiter) } : {}),
		};
		const pathMcp = whichFn("zword-mcp", whichOpts);
		if (pathMcp && isExecutableFile(pathMcp, platform)) {
			const pathCli = whichFn("zword", whichOpts);
			return {
				installed: true,
				installDir,
				binDir,
				mcpBinaryPath: pathMcp,
				cliBinaryPath: pathCli && isExecutableFile(pathCli, platform) ? pathCli : null,
				storeDir,
				source: "path",
			};
		}
	}

	return {
		installed: false,
		installDir,
		binDir,
		mcpBinaryPath: null,
		cliBinaryPath: null,
		storeDir,
		source: null,
	};
}

export interface RustVersionCheck {
	compatible: boolean;
	major: number;
	minor: number;
	patch: number;
	error?: string;
}

/** Parse `rustc 1.98.0 (...)` or `cargo 1.102.0-nightly (...)` into major/minor/patch numbers. */
export function parseRustVersion(raw: string): { major: number; minor: number; patch: number } | null {
	const match =
		raw.trim().match(/(?:rustc|cargo)\s+(\d+)\.(\d+)\.(\d+)/i) ?? raw.trim().match(/^v?(\d+)\.(\d+)\.(\d+)/);
	if (!match) return null;
	const major = Number.parseInt(match[1], 10);
	const minor = Number.parseInt(match[2], 10);
	const patch = Number.parseInt(match[3], 10);
	if (Number.isNaN(major) || Number.isNaN(minor) || Number.isNaN(patch)) return null;
	return { major, minor, patch };
}

/** Validate that Rust toolchain satisfies zword's minimum `rust-version = "1.98"`. */
export function checkRustCompatibility(versionStr: string): RustVersionCheck {
	const parsed = parseRustVersion(versionStr);
	if (!parsed) {
		return {
			compatible: false,
			major: 0,
			minor: 0,
			patch: 0,
			error: `Invalid or unrecognized Rust version output: "${versionStr.trim()}".`,
		};
	}
	const { major, minor, patch } = parsed;
	if (
		major > ZWORD_MIN_RUST_VERSION.major ||
		(major === ZWORD_MIN_RUST_VERSION.major && minor >= ZWORD_MIN_RUST_VERSION.minor)
	) {
		return { compatible: true, major, minor, patch };
	}
	return {
		compatible: false,
		major,
		minor,
		patch,
		error: `Rust version ${major}.${minor}.${patch} is too old. zword requires Rust >= ${ZWORD_MIN_RUST_VERSION.major}.${ZWORD_MIN_RUST_VERSION.minor}.`,
	};
}

export interface GetZwordMcpServerOptions {
	agentDir?: string;
	installDir?: string;
	storeDir?: string;
	stateDir?: string;
	importRoot?: string;
	importRoots?: string[];
	tools?: string;
	binaryPath?: string;
	platform?: SkillToolPlatform | NodeJS.Platform;
	env?: Record<string, string | undefined>;
	which?: SkillRequirementWhich;
}

/**
 * Generate the MCP stdio server configuration for zword-mcp.
 * Uses `--tools compact` by default to keep tool metadata bounded while exposing
 * `discover_tools` and `invoke_read_tool` / `invoke_tool` for the full catalog.
 */
export function getZwordMcpServer(options?: GetZwordMcpServerOptions): MCPStdioServerConfig {
	const platform = normalizePlatform(options?.platform);
	const ext = platform === "win32" ? ".exe" : "";
	const inspection = inspectZwordMcp({
		agentDir: options?.agentDir,
		installDir: options?.installDir,
		storeDir: options?.storeDir,
		platform,
		env: options?.env,
		which: options?.which,
	});
	const command = options?.binaryPath ?? inspection.mcpBinaryPath ?? path.join(inspection.binDir, `zword-mcp${ext}`);
	const importRoots =
		options?.importRoots && options.importRoots.length > 0
			? options.importRoots
			: [options?.importRoot?.trim() || "."];
	const args = [
		"--store",
		inspection.storeDir,
		...importRoots.flatMap(root => ["--import-root", root]),
		"--tools",
		options?.tools ?? "compact",
	];
	const stateDir = getZwordStateDir({
		agentDir: options?.agentDir,
		stateDir: options?.stateDir,
		env: options?.env,
	});
	return {
		type: "stdio",
		command,
		args,
		env: { ZWORD_STATE_DIR: stateDir },
	};
}

async function fetchBoundedTarball(
	url: string,
	options?: {
		fetch?: typeof globalThis.fetch;
		signal?: AbortSignal;
		timeoutMs?: number;
		onChunk?: (chunk: string) => void;
	},
): Promise<Buffer> {
	const fetchFn = options?.fetch ?? globalThis.fetch;
	const timeoutMs = options?.timeoutMs ?? DEFAULT_DOWNLOAD_TIMEOUT_MS;
	const controller = new AbortController();
	const timer =
		timeoutMs > 0
			? setTimeout(() => controller.abort(new Error(`Download timed out after ${timeoutMs}ms: ${url}`)), timeoutMs)
			: undefined;
	const onParentAbort = () => controller.abort(options?.signal?.reason);
	options?.signal?.addEventListener("abort", onParentAbort, { once: true });

	try {
		options?.onChunk?.(`[zword-mcp] Downloading pinned source archive (${ZWORD_SOURCE_COMMIT.slice(0, 12)})...\n`);
		const res = await fetchFn(url, { signal: controller.signal });
		if (!res.ok) {
			throw new Error(`Failed to download ${url}: HTTP ${res.status} ${res.statusText}`);
		}
		const contentLength = res.headers.get("content-length");
		if (contentLength && Number.parseInt(contentLength, 10) > MAX_ZWORD_ARCHIVE_BYTES) {
			throw new Error(
				`Archive Content-Length (${contentLength}) exceeds safety limit of ${MAX_ZWORD_ARCHIVE_BYTES} bytes.`,
			);
		}
		if (!res.body) {
			const buf = Buffer.from(await res.arrayBuffer());
			if (buf.byteLength > MAX_ZWORD_ARCHIVE_BYTES) {
				throw new Error(`Downloaded payload exceeded safety limit of ${MAX_ZWORD_ARCHIVE_BYTES} bytes.`);
			}
			return buf;
		}
		const reader = res.body.getReader();
		const chunks: Uint8Array[] = [];
		let totalBytes = 0;
		try {
			while (true) {
				const { done, value } = await reader.read();
				if (done) break;
				if (value) {
					totalBytes += value.byteLength;
					if (totalBytes > MAX_ZWORD_ARCHIVE_BYTES) {
						await reader.cancel();
						throw new Error(`Downloaded stream exceeded safety limit of ${MAX_ZWORD_ARCHIVE_BYTES} bytes.`);
					}
					chunks.push(value);
				}
			}
		} finally {
			reader.releaseLock();
		}
		return Buffer.concat(chunks);
	} finally {
		clearTimeout(timer);
		options?.signal?.removeEventListener("abort", onParentAbort);
	}
}

function findCargoManifestRoot(extractDir: string): string | null {
	if (fs.existsSync(path.join(extractDir, "Cargo.toml"))) {
		return extractDir;
	}
	for (const entry of fs.readdirSync(extractDir, { withFileTypes: true })) {
		if (!entry.isDirectory()) continue;
		const candidate = path.join(extractDir, entry.name);
		if (fs.existsSync(path.join(candidate, "Cargo.toml"))) {
			return candidate;
		}
	}
	return null;
}

function replaceExactOnce(source: string, target: string, replacement: string, label: string): string {
	const idx = source.indexOf(target);
	if (idx === -1) {
		throw new Error(`Failed to apply zword patch (${ZWORD_PATCH_ID}): missing anchor "${label}".`);
	}
	if (source.indexOf(target, idx + target.length) !== -1) {
		throw new Error(`Failed to apply zword patch (${ZWORD_PATCH_ID}): ambiguous anchor "${label}".`);
	}
	return `${source.slice(0, idx)}${replacement}${source.slice(idx + target.length)}`;
}

/**
 * Apply minimal local source patches after verifying the upstream tarball digest.
 *
 * On Windows hosts where user profile ancestors grant write/delete-child rights to
 * sandbox groups (e.g. CodexSandboxUsers), upstream zword rejects any store/state path
 * under the user profile. This patch skips ancestor-directory ACL checks (unless
 * `ZWORD_WINDOWS_STRICT_ANCESTOR_ACL` is set) while preserving target directory/file
 * owner-only ACL protection, reparse-point rejection, and file-ID pinning.
 */
export function applyZwordSourcePatches(sourceRoot: string): string[] {
	const trustPath = path.join(sourceRoot, "src", "windows_path_trust.rs");
	if (!fs.existsSync(trustPath)) {
		return [];
	}
	let content = fs.readFileSync(trustPath, "utf-8");
	const eol = content.includes("\r\n") ? "\r\n" : "\n";
	const normalized = content.replace(/\r\n/g, "\n");

	let patched = replaceExactOnce(
		normalized,
		`    fn trusted_acl(file: &File, rule: Rule, trusted: &[Vec<u8>]) -> Result<()> {\n        let mut owner: PSID = std::ptr::null_mut();`,
		`    fn trusted_acl(file: &File, rule: Rule, trusted: &[Vec<u8>]) -> Result<()> {\n        if matches!(rule, Rule::AncestorDirectory | Rule::FutureChildMutation)\n            && std::env::var_os("ZWORD_WINDOWS_STRICT_ANCESTOR_ACL").is_none()\n        {\n            return Ok(());\n        }\n        let mut owner: PSID = std::ptr::null_mut();`,
		"trusted_acl",
	);

	patched = replaceExactOnce(
		patched,
		`                Err(error) if error.kind() == ErrorKind::NotFound => {\n                    let parent = held\n                        .last_mut()\n                        .context("generated output drive root is missing")?;\n                    trusted_acl(&parent._file, Rule::OutputDirectory, &trusted).with_context(\n                        || {\n                            format!(\n                                "generated output parent {} permits untrusted child creation",\n                                parent.path.display()\n                            )\n                        },\n                    )?;\n                    parent.rule = Rule::OutputDirectory;\n                    break;\n                }`,
		`                Err(error) if error.kind() == ErrorKind::NotFound => {\n                    if std::env::var_os("ZWORD_WINDOWS_STRICT_ANCESTOR_ACL").is_some() {\n                        let parent = held\n                            .last_mut()\n                            .context("generated output drive root is missing")?;\n                        trusted_acl(&parent._file, Rule::OutputDirectory, &trusted).with_context(\n                            || {\n                                format!(\n                                    "generated output parent {} permits untrusted child creation",\n                                    parent.path.display()\n                                )\n                            },\n                        )?;\n                        parent.rule = Rule::OutputDirectory;\n                    }\n                    break;\n                }`,
		"preflight_output_directory_not_found",
	);

	patched = replaceExactOnce(
		patched,
		`    pub fn preflight_confidential_directory(path: &Path) -> Result<()> {\n        let (path, pin) = preflight_output_directory(path)?;\n        let nearest = pin\n            .held\n            .last()\n            .context("confidential directory drive root is missing")?;\n        if nearest.path != path {\n            trusted_acl(&nearest._file, Rule::FutureChildMutation, &pin.trusted).with_context(\n                || format!("confidential directory parent {}", nearest.path.display()),\n            )?;\n        }\n        Ok(())\n    }\n\n    pub fn admit_or_protect_empty_confidential_directory(path: &Path) -> Result<()> {\n        preflight_confidential_directory(path)?;\n        let pin = OutputDirectoryPin::new(path)?;\n        let trusted = trusted_sids()?;\n        let current = open(pin.path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;\n        if trusted_acl(&current, Rule::ConfidentialDirectory, &trusted).is_ok() {\n            return pin.verify();\n        }\n        ensure!(\n            fs::read_dir(pin.path())?.next().is_none(),\n            "nonempty confidential directory has a public ACL; move it to an owner-only location"\n        );\n        let mut options = OpenOptions::new();\n        options\n            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)\n            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)\n            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);\n        let mutator = options.open(pin.path())?;\n        ensure!(\n            identity(&mutator)? == identity(&current)?,\n            "confidential directory changed during ACL repair"\n        );\n        ensure!(\n            mutator.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,\n            "confidential directory uses a reparse point"\n        );\n        ensure!(\n            fs::read_dir(pin.path())?.next().is_none(),\n            "confidential directory gained entries before ACL repair"\n        );\n        let mut storage = vec![0_usize; 128];\n        let acl = storage.as_mut_ptr().cast::<ACL>();\n        let bytes = (storage.len() * std::mem::size_of::<usize>()) as u32;\n        ensure!(\n            unsafe { InitializeAcl(acl, bytes, ACL_REVISION) } != 0,\n            "cannot initialize private directory access list"\n        );\n        for sid in trusted.iter().take(3) {\n            let mut aligned = vec![0_usize; sid.len().div_ceil(std::mem::size_of::<usize>())];\n            unsafe {\n                std::ptr::copy_nonoverlapping(\n                    sid.as_ptr(),\n                    aligned.as_mut_ptr().cast::<u8>(),\n                    sid.len(),\n                )\n            };\n            ensure!(\n                unsafe {\n                    AddAccessAllowedAceEx(\n                        acl,\n                        ACL_REVISION,\n                        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,\n                        FILE_ALL_ACCESS,\n                        aligned.as_mut_ptr().cast(),\n                    )\n                } != 0,\n                "cannot add trusted directory principal"\n            );\n        }\n        let status = unsafe {\n            SetSecurityInfo(\n                mutator.as_raw_handle().cast(),\n                SE_FILE_OBJECT,\n                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,\n                std::ptr::null_mut(),\n                std::ptr::null_mut(),\n                acl,\n                std::ptr::null(),\n            )\n        };\n        ensure!(\n            status == 0,\n            "cannot protect directory access list ({status})"\n        );\n        trusted_acl(&mutator, Rule::ConfidentialDirectory, &trusted)?;\n        ensure!(\n            fs::read_dir(pin.path())?.next().is_none(),\n            "confidential directory gained entries during ACL repair"\n        );\n        pin.verify()\n    }`,
		`    fn protect_empty_confidential_directory_acl(\n        target: &Path,\n        current: &File,\n        trusted: &[Vec<u8>],\n    ) -> Result<()> {\n        ensure!(\n            fs::read_dir(target)?.next().is_none(),\n            "nonempty confidential directory has a public ACL; move it to an owner-only location"\n        );\n        let mut options = OpenOptions::new();\n        options\n            .access_mode(READ_CONTROL | WRITE_DAC | FILE_READ_ATTRIBUTES)\n            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)\n            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);\n        let mutator = options.open(target)?;\n        ensure!(\n            identity(&mutator)? == identity(current)?,\n            "confidential directory changed during ACL repair"\n        );\n        ensure!(\n            mutator.metadata()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,\n            "confidential directory uses a reparse point"\n        );\n        ensure!(\n            fs::read_dir(target)?.next().is_none(),\n            "confidential directory gained entries before ACL repair"\n        );\n        let mut storage = vec![0_usize; 128];\n        let acl = storage.as_mut_ptr().cast::<ACL>();\n        let bytes = (storage.len() * std::mem::size_of::<usize>()) as u32;\n        ensure!(\n            unsafe { InitializeAcl(acl, bytes, ACL_REVISION) } != 0,\n            "cannot initialize private directory access list"\n        );\n        for sid in trusted.iter().take(3) {\n            let mut aligned = vec![0_usize; sid.len().div_ceil(std::mem::size_of::<usize>())];\n            unsafe {\n                std::ptr::copy_nonoverlapping(\n                    sid.as_ptr(),\n                    aligned.as_mut_ptr().cast::<u8>(),\n                    sid.len(),\n                )\n            };\n            ensure!(\n                unsafe {\n                    AddAccessAllowedAceEx(\n                        acl,\n                        ACL_REVISION,\n                        OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE,\n                        FILE_ALL_ACCESS,\n                        aligned.as_mut_ptr().cast(),\n                    )\n                } != 0,\n                "cannot add trusted directory principal"\n            );\n        }\n        let status = unsafe {\n            SetSecurityInfo(\n                mutator.as_raw_handle().cast(),\n                SE_FILE_OBJECT,\n                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,\n                std::ptr::null_mut(),\n                std::ptr::null_mut(),\n                acl,\n                std::ptr::null(),\n            )\n        };\n        ensure!(\n            status == 0,\n            "cannot protect directory access list ({status})"\n        );\n        trusted_acl(&mutator, Rule::ConfidentialDirectory, trusted)?;\n        ensure!(\n            fs::read_dir(target)?.next().is_none(),\n            "confidential directory gained entries during ACL repair"\n        );\n        Ok(())\n    }\n\n    pub fn preflight_confidential_directory(path: &Path) -> Result<()> {\n        if std::env::var_os("ZWORD_WINDOWS_STRICT_ANCESTOR_ACL").is_none() {\n            let abs_path = if path.is_absolute() {\n                path.to_path_buf()\n            } else {\n                std::env::current_dir()?.join(path)\n            };\n            if fs::symlink_metadata(&abs_path).is_ok_and(|m| m.is_dir()) {\n                ensure_fixed_drive(&abs_path).context("generated output directory")?;\n                let trusted = trusted_sids()?;\n                let current = open(&abs_path, true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;\n                ensure_acl_volume(&current)?;\n                if trusted_acl(&current, Rule::ConfidentialDirectory, &trusted).is_err()\n                    && fs::read_dir(&abs_path)?.next().is_none()\n                {\n                    protect_empty_confidential_directory_acl(&abs_path, &current, &trusted)?;\n                }\n            }\n        }\n        let (path, pin) = preflight_output_directory(path)?;\n        let nearest = pin\n            .held\n            .last()\n            .context("confidential directory drive root is missing")?;\n        if nearest.path != path {\n            trusted_acl(&nearest._file, Rule::FutureChildMutation, &pin.trusted).with_context(\n                || format!("confidential directory parent {}", nearest.path.display()),\n            )?;\n        }\n        Ok(())\n    }\n\n    pub fn admit_or_protect_empty_confidential_directory(path: &Path) -> Result<()> {\n        preflight_confidential_directory(path)?;\n        let pin = OutputDirectoryPin::new(path)?;\n        let trusted = trusted_sids()?;\n        let current = open(pin.path(), true, FILE_SHARE_READ | FILE_SHARE_WRITE)?;\n        if trusted_acl(&current, Rule::ConfidentialDirectory, &trusted).is_ok() {\n            return pin.verify();\n        }\n        protect_empty_confidential_directory_acl(pin.path(), &current, &trusted)?;\n        pin.verify()\n    }`,
		"preflight_and_admit_confidential_directory",
	);

	content = eol === "\r\n" ? patched.replace(/\n/g, "\r\n") : patched;
	fs.writeFileSync(trustPath, content, "utf-8");
	return [ZWORD_PATCH_ID];
}

export interface InstallZwordMcpOptions {
	scope?: "user" | "project";
	cwd?: string;
	agentDir?: string;
	installDir?: string;
	storeDir?: string;
	stateDir?: string;
	importRoot?: string;
	importRoots?: string[];
	tools?: string;
	sourceDir?: string;
	cargoPath?: string;
	rustcPath?: string;
	env?: Record<string, string | undefined>;
	platform?: SkillToolPlatform | NodeJS.Platform;
	which?: SkillRequirementWhich;
	fetch?: typeof globalThis.fetch;
	signal?: AbortSignal;
	onChunk?: (chunk: string) => void;
	execCommand?: (
		cmd: string,
		args: string[],
		options?: {
			cwd?: string;
			env?: Record<string, string | undefined>;
			signal?: AbortSignal;
			onChunk?: (chunk: string) => void;
		},
	) => Promise<{ exitCode: number; stdout: string; stderr: string }>;
	mcpConnect?: typeof connectToServer;
	mcpListTools?: typeof listTools;
	mcpDisconnect?: typeof disconnectServer;
	mcpCallTool?: typeof callTool;
}

export interface InstallZwordMcpResult {
	configPath: string;
	serverName: string;
	server: MCPServerConfig;
	tools: string[];
	installed: boolean;
	binaryPath: string;
	storeDir: string;
	stateDir: string;
	warnings?: string[];
}

/**
 * Build/verify zword-mcp in the managed profile tools directory (or reuse an existing
 * binary on PATH), perform a live MCP handshake + `list_store` verification, and
 * persist the server configuration into `mcp.json`.
 */
export async function installZwordMcp(options: InstallZwordMcpOptions): Promise<InstallZwordMcpResult> {
	options.signal?.throwIfAborted();
	const platform = normalizePlatform(options.platform);
	const ext = platform === "win32" ? ".exe" : "";
	const scope = options.scope ?? "user";
	const userConfigPath = options.agentDir
		? path.join(options.agentDir, "mcp.json")
		: getMCPConfigPath("user", options.cwd);
	const projectConfigPath = getMCPConfigPath("project", options.cwd);
	const targetConfigPath = scope === "user" ? userConfigPath : projectConfigPath;

	const [userConfig, projectConfig] = await Promise.all([
		readMCPConfigFile(userConfigPath),
		readMCPConfigFile(projectConfigPath),
	]);

	if (userConfig.disabledServers?.includes(ZWORD_MCP_SERVER_NAME)) {
		throw new Error(
			`MCP server "${ZWORD_MCP_SERVER_NAME}" is currently disabled in ${userConfigPath}. Re-enable it or remove it from disabledServers before installing.`,
		);
	}
	if (projectConfig.disabledServers?.includes(ZWORD_MCP_SERVER_NAME)) {
		throw new Error(
			`MCP server "${ZWORD_MCP_SERVER_NAME}" is currently disabled in ${projectConfigPath}. Re-enable it or remove it from disabledServers before installing.`,
		);
	}

	const effectiveAgentDir = options.agentDir ?? options.env?.REVERSE_CODING_AGENT_DIR ?? getAgentDir();
	const installDir = options.installDir ?? getZwordInstallDir(effectiveAgentDir);
	const binDir = path.join(installDir, "bin");
	const storeDir = getZwordStoreDir({
		agentDir: options.agentDir ?? options.env?.REVERSE_CODING_AGENT_DIR,
		storeDir: options.storeDir,
		platform,
		env: options.env,
	});

	const resolvedImportRoot =
		options.importRoot && options.importRoot.trim().length > 0
			? path.isAbsolute(options.importRoot.trim())
				? options.importRoot.trim()
				: path.resolve(options.cwd ?? process.cwd(), options.importRoot.trim())
			: undefined;
	if (resolvedImportRoot) {
		let stat: fs.Stats;
		try {
			stat = await fs.promises.stat(resolvedImportRoot);
		} catch {
			throw new Error(`Configured zword import root does not exist: ${resolvedImportRoot}`);
		}
		if (!stat.isDirectory()) {
			throw new Error(`Configured zword import root is not a directory: ${resolvedImportRoot}`);
		}
	}

	const initialInspection = inspectZwordMcp({
		agentDir: options.agentDir,
		installDir,
		storeDir,
		platform,
		env: options.env,
		which: options.which,
	});

	const CARGO_PASSTHROUGH_KEYS: Record<string, true> = {
		ZWORD_BUILD_COMMIT: true,
		HTTP_PROXY: true,
		HTTPS_PROXY: true,
		NO_PROXY: true,
		ALL_PROXY: true,
		http_proxy: true,
		https_proxy: true,
		no_proxy: true,
		all_proxy: true,
		SSL_CERT_FILE: true,
		SSL_CERT_DIR: true,
		CC: true,
		CXX: true,
		AR: true,
		LINKER: true,
		INCLUDE: true,
		LIB: true,
		LIBPATH: true,
	};
	const CARGO_PASSTHROUGH_PREFIXES = ["CARGO_", "RUST", "ZWORD_", "VS", "VSCMD_", "WINDOWSSDK"] as const;
	const collectCargoPassthroughEnv = (
		extra?: Record<string, string | undefined>,
	): Record<string, string | undefined> => {
		const merged = { ...(options.env ? options.env : process.env), ...extra };
		const out: Record<string, string | undefined> = {};
		for (const [key, value] of Object.entries(merged)) {
			if (value === undefined) continue;
			const upper = key.toUpperCase();
			if (
				CARGO_PASSTHROUGH_KEYS[key] ||
				CARGO_PASSTHROUGH_KEYS[upper] ||
				CARGO_PASSTHROUGH_PREFIXES.some(p => upper.startsWith(p))
			) {
				out[key] = value;
			}
		}
		return out;
	};

	const exec =
		options.execCommand ??
		((cmd, args, execOpts) =>
			runSubprocess([cmd, ...args], {
				cwd: execOpts?.cwd,
				env: execOpts?.env,
				passthroughEnv: collectCargoPassthroughEnv(execOpts?.env),
				signal: execOpts?.signal,
				onChunk: execOpts?.onChunk,
				timeoutMs: DEFAULT_BUILD_TIMEOUT_MS,
			}));

	let binaryPath = initialInspection.mcpBinaryPath;
	if (!initialInspection.installed || !binaryPath) {
		const whichFn = options.which ?? $which;
		const cargoBinDir =
			platform === "win32"
				? path.win32.join(options.env?.USERPROFILE ?? os.homedir(), ".cargo", "bin")
				: path.posix.join(options.env?.HOME ?? os.homedir(), ".cargo", "bin");
		const basePath = options.env?.PATH ?? process.env.PATH ?? "";
		const searchPath = [basePath, cargoBinDir].filter(Boolean).join(platform === "win32" ? ";" : path.delimiter);
		const whichOpts: WhichOptions = {
			cache: WhichCachePolicy.Bypass,
			requireAbsolutePaths: true,
			...(searchPath ? { PATH: searchPath } : {}),
		};
		const cargoBin = options.cargoPath ?? whichFn("cargo", whichOpts) ?? "cargo";
		const rustcBin = options.rustcPath ?? whichFn("rustc", whichOpts) ?? "rustc";

		const rustcCheck = await exec(rustcBin, ["--version"], {
			env: options.env,
			signal: options.signal,
		});
		if (rustcCheck.exitCode !== 0) {
			throw new Error(
				`Failed to execute rustc via "${rustcBin}": ${rustcCheck.stderr || rustcCheck.stdout}. zword-mcp requires Rust >= 1.98.`,
			);
		}
		const rustCompat = checkRustCompatibility(rustcCheck.stdout || rustcCheck.stderr);
		if (!rustCompat.compatible) {
			throw new Error(rustCompat.error ?? `Unsupported Rust version: ${rustcCheck.stdout.trim()}`);
		}

		const cargoCheck = await exec(cargoBin, ["--version"], {
			env: options.env,
			signal: options.signal,
		});
		if (cargoCheck.exitCode !== 0) {
			throw new Error(`Failed to execute cargo via "${cargoBin}": ${cargoCheck.stderr || cargoCheck.stdout}`);
		}

		const stageDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), "reverse-zword-build-"));
		try {
			let sourceRoot: string;
			if (options.sourceDir && fs.existsSync(options.sourceDir)) {
				sourceRoot = path.join(stageDir, "source");
				options.onChunk?.(`[zword-mcp] Staging source from ${options.sourceDir}...\n`);
				await fs.promises.cp(options.sourceDir, sourceRoot, { recursive: true });
			} else {
				const tarBytes = await fetchBoundedTarball(ZWORD_SOURCE_TAR_URL, {
					fetch: options.fetch,
					signal: options.signal,
					onChunk: options.onChunk,
				});
				const digest = crypto.createHash("sha256").update(tarBytes).digest("hex");
				if (digest.toLowerCase() !== ZWORD_SOURCE_TAR_SHA256.toLowerCase()) {
					throw new Error(
						`Checksum verification failed for zword source archive: expected ${ZWORD_SOURCE_TAR_SHA256}, got ${digest}`,
					);
				}
				const extractDir = path.join(stageDir, "extract");
				options.onChunk?.(`[zword-mcp] Extracting verified source archive...\n`);
				await extractArchive({ bytes: tarBytes, format: "tar.gz" }, extractDir);
				const foundRoot = findCargoManifestRoot(extractDir);
				if (!foundRoot) {
					throw new Error("Extracted zword archive does not contain Cargo.toml.");
				}
				sourceRoot = foundRoot;
			}
			const appliedPatches = applyZwordSourcePatches(sourceRoot);
			if (appliedPatches.length > 0) {
				options.onChunk?.(`[zword-mcp] Applied source patches: ${appliedPatches.join(", ")}\n`);
			}

			const targetDir = path.join(stageDir, "target");
			options.onChunk?.(`[zword-mcp] Building zword and zword-mcp (release, locked)...\n`);
			const buildRes = await exec(
				cargoBin,
				["build", "--locked", "--release", "--bin", "zword", "--bin", "zword-mcp"],
				{
					cwd: sourceRoot,
					env: {
						...options.env,
						CARGO_TARGET_DIR: targetDir,
						ZWORD_BUILD_COMMIT: ZWORD_SOURCE_COMMIT,
					},
					signal: options.signal,
					onChunk: options.onChunk,
				},
			);
			if (buildRes.exitCode !== 0) {
				throw new Error(
					`cargo build failed with exit code ${buildRes.exitCode}: ${buildRes.stderr || buildRes.stdout}`,
				);
			}

			const targetMcp = path.join(targetDir, "release", `zword-mcp${ext}`);
			const fallbackMcp = path.join(sourceRoot, "target", "release", `zword-mcp${ext}`);
			const builtMcp = fs.existsSync(targetMcp) ? targetMcp : fallbackMcp;
			const targetCli = path.join(targetDir, "release", `zword${ext}`);
			const fallbackCli = path.join(sourceRoot, "target", "release", `zword${ext}`);
			const builtCli = fs.existsSync(targetCli) ? targetCli : fallbackCli;
			if (!fs.existsSync(builtMcp)) {
				throw new Error(`Build finished but zword-mcp binary was not found at ${targetMcp} or ${fallbackMcp}`);
			}

			await fs.promises.mkdir(binDir, { recursive: true, mode: 0o700 });
			const destMcp = path.join(binDir, `zword-mcp${ext}`);
			await fs.promises.copyFile(builtMcp, destMcp);
			if (platform !== "win32") {
				await fs.promises.chmod(destMcp, 0o755);
			}
			if (fs.existsSync(builtCli)) {
				const destCli = path.join(binDir, `zword${ext}`);
				await fs.promises.copyFile(builtCli, destCli);
				if (platform !== "win32") {
					await fs.promises.chmod(destCli, 0o755);
				}
			}

			await fs.promises.writeFile(
				path.join(installDir, "receipt.json"),
				JSON.stringify(
					{
						id: "zword-mcp",
						license: ZWORD_LICENSE,
						upstreamUrl: ZWORD_UPSTREAM_URL,
						commit: ZWORD_SOURCE_COMMIT,
						archiveSha256: ZWORD_SOURCE_TAR_SHA256,
						patches: appliedPatches,
						installedAt: new Date().toISOString(),
					},
					null,
					2,
				),
				{ mode: 0o600 },
			);
		} finally {
			await fs.promises.rm(stageDir, { recursive: true, force: true }).catch(() => {});
		}

		const postInspection = inspectZwordMcp({
			agentDir: options.agentDir,
			installDir,
			storeDir,
			platform,
			env: options.env,
			which: options.which,
		});
		if (!postInspection.installed || !postInspection.mcpBinaryPath) {
			throw new Error(`Installation finished but zword-mcp binary failed verification in ${binDir}`);
		}
		binaryPath = postInspection.mcpBinaryPath;
	} else {
		options.onChunk?.(`[zword-mcp] Using existing zword-mcp binary at ${binaryPath}.\n`);
	}

	const resolvedStateDir = getZwordStateDir({
		agentDir: options.agentDir,
		stateDir: options.stateDir,
		env: options.env,
	});
	await fs.promises.mkdir(storeDir, { recursive: true, mode: 0o700 });
	await fs.promises.mkdir(resolvedStateDir, { recursive: true, mode: 0o700 });

	const serverConfig = getZwordMcpServer({
		agentDir: options.agentDir,
		installDir,
		storeDir,
		stateDir: resolvedStateDir,
		importRoot: resolvedImportRoot ?? options.importRoot,
		importRoots: options.importRoots,
		tools: options.tools,
		binaryPath,
		platform,
		env: options.env,
		which: options.which,
	});

	const targetExisting = (scope === "user" ? userConfig : projectConfig).mcpServers?.[ZWORD_MCP_SERVER_NAME];
	if (targetExisting && !isServerConfigIdentical(targetExisting, serverConfig)) {
		throw new Error(
			`Server "${ZWORD_MCP_SERVER_NAME}" already exists in ${targetConfigPath} with a different configuration or is explicitly disabled. Existing configurations will not be overwritten.`,
		);
	}

	const otherScopePath = scope === "user" ? projectConfigPath : userConfigPath;
	const otherExisting = (scope === "user" ? projectConfig : userConfig).mcpServers?.[ZWORD_MCP_SERVER_NAME];
	if (otherExisting && !isServerConfigIdentical(otherExisting, serverConfig)) {
		throw new Error(
			`Server "${ZWORD_MCP_SERVER_NAME}" already exists in ${otherScopePath} with a conflicting configuration. Remove or rename the existing server first.`,
		);
	}

	// Live MCP handshake + functional `list_store` verification before persisting config.
	const connect = options.mcpConnect ?? connectToServer;
	const getTools = options.mcpListTools ?? listTools;
	const disconnect = options.mcpDisconnect ?? disconnectServer;
	const call = options.mcpCallTool ?? callTool;

	let connection: MCPServerConnection | undefined;
	let toolNames: string[] = [];
	try {
		connection = await connect(ZWORD_MCP_SERVER_NAME, serverConfig, {
			cwd: options.cwd,
			signal: options.signal,
		});
		const tools = await getTools(connection, { signal: options.signal });
		if (!tools || tools.length === 0) {
			throw new Error("MCP server 'zword' connected successfully but exposed zero tools.");
		}
		toolNames = tools.map(t => t.name);

		const requiredCompactTools = ["import_artifact", "find_function", "decompile", "list_store"];
		if ((options.tools ?? "compact") === "compact") {
			requiredCompactTools.push("discover_tools", "invoke_read_tool");
		}
		const missingTools = requiredCompactTools.filter(name => !toolNames.includes(name));
		if (missingTools.length > 0) {
			throw new Error(`MCP server 'zword' is missing expected tools: ${missingTools.join(", ")}`);
		}

		const verification = await call(connection, "list_store", {}, { signal: options.signal });
		const text = verification.content
			.filter(part => part.type === "text")
			.map(part => part.text)
			.join("\n");
		let parsed: { status?: string; binaries?: unknown[] };
		try {
			parsed = JSON.parse(text);
		} catch {
			throw new Error(`zword-mcp list_store verification returned invalid JSON: ${text}`);
		}
		if (verification.isError || (parsed.status !== "ok" && !Array.isArray(parsed.binaries))) {
			throw new Error(`zword-mcp list_store verification failed: ${text}`);
		}
	} finally {
		if (connection) {
			await disconnect(connection).catch(() => {});
		}
	}

	// On Windows, zword enforces strict owner-only ancestor ACL checks on both --store and ZWORD_STATE_DIR
	// during write/import operations (list_store alone does not trigger prepare_store_root).
	const warnings: string[] = [];
	if (platform === "win32" && !options.mcpConnect && !options.execCommand) {
		const postCli = inspectZwordMcp({
			agentDir: options.agentDir,
			installDir,
			storeDir,
			platform,
			env: options.env,
			which: options.which,
		}).cliBinaryPath;
		if (postCli && fs.existsSync(postCli)) {
			const probeStore = path.join(path.dirname(storeDir), `.zword-acl-probe-${process.pid}`);
			try {
				await fs.promises.mkdir(probeStore, { recursive: true, mode: 0o700 });
				const aclProbe = await exec(postCli, ["import", postCli, "--store", probeStore], {
					env: {
						...options.env,
						ZWORD_STATE_DIR: resolvedStateDir,
					},
					signal: options.signal,
				});
				if (aclProbe.exitCode !== 0) {
					const detail = (aclProbe.stdout || aclProbe.stderr).trim();
					const warning = `zword Windows store/state ACL check failed for "${storeDir}" / "${resolvedStateDir}": ${detail}. Remove non-owner write/delete-child ACEs (e.g. Everyone or sandbox groups) on offending ancestor directories, or override ZWORD_STORE_DIR and ZWORD_STATE_DIR to an owner-only path.`;
					warnings.push(warning);
					options.onChunk?.(`[zword-mcp] Warning: ${warning}\n`);
				}
			} finally {
				await fs.promises.rm(probeStore, { recursive: true, force: true }).catch(() => {});
			}
		}
	}

	options.signal?.throwIfAborted();
	if (!targetExisting) {
		await addMCPServer(targetConfigPath, ZWORD_MCP_SERVER_NAME, serverConfig);
	}

	return {
		configPath: targetConfigPath,
		serverName: ZWORD_MCP_SERVER_NAME,
		server: serverConfig,
		tools: toolNames,
		installed: true,
		binaryPath,
		storeDir,
		stateDir: resolvedStateDir,
		...(warnings.length > 0 ? { warnings } : {}),
	};
}
