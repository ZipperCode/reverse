/**
 * Session-scoped spill storage for truncated tool outputs and shaped originals.
 *
 * Spill `N` is the file `<N>.log` at the session's `local://` root, read back as
 * `local://<N>.log` (see `spillUrl` in `@reverse/utils`).
 */
import * as fsSync from "node:fs";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { isEexist, logger, spillFileName, spillIdOfFileName, toError } from "@reverse/utils";
import { replaceFileAtomically } from "../utils/atomic-file";

/**
 * Sanitize a tool name for safe use as the middle segment of the artifact
 * filename (`${id}.${toolType}.log`). Built-in tool names are fixed, but MCP,
 * extension, and RPC-host tool names are arbitrary and may contain path
 * separators (`/`, `\`) or traversal sequences (`..`) that would otherwise let
 * a spilled artifact escape the artifacts directory. Collapse everything
 * outside `[A-Za-z0-9_-]` to `_`, and cap the length so an arbitrarily long
 * name cannot overflow the filesystem's filename limit (ENAMETOOLONG). Fall
 * back to `tool` when nothing survives.
 */
function sanitizeToolType(toolType: string): string {
	const sanitized = toolType
		.replace(/[^A-Za-z0-9_-]+/g, "_")
		.slice(0, 64)
		.replace(/^_+|_+$/g, "");
	return sanitized.length > 0 ? sanitized : "tool";
}

// 语义分析产物与原始恢复快照不计入流式日志累计预算，避免截断或拒写逆向分析结论。
const SEMANTIC_ARTIFACT_TOOL_TYPES: Record<string, true> = {
	shake: true,
	deobfuscate_msynth: true,
	deobfuscate_d810: true,
	"elf-query": true,
	native_recover: true,
	triton_analyze: true,
	ida: true,
	"bash-original": true,
};

/**
 * Persist an artifact only when the filesystem confirms the complete payload is
 * readable, then swap it into place atomically.
 *
 * Content is staged to a temporary sibling and verified (byte count, on-disk
 * size, readability) before an atomic `rename` publishes it. `agent://<id>`
 * discovers `${id}.md` by scanning the artifacts directory rather than reading
 * `result.outputPath`, so a direct in-place write that fell short would leave a
 * truncated file resolvable as incomplete output and a failed follow-up write
 * would destroy the prior valid artifact. Staging keeps both hazards out: on
 * any failure the temp file is removed and the existing artifact at `path` is
 * untouched.
 *
 * Returns the verified UTF-8 byte count.
 */
export async function writeArtifact(path: string, content: string): Promise<number> {
	const expectedBytes = Buffer.byteLength(content);
	const tempPath = `${path}.tmp-${crypto.randomUUID()}`;
	try {
		const writtenBytes = await Bun.write(tempPath, content);
		if (writtenBytes !== expectedBytes) {
			throw new Error(`Artifact write incomplete: wrote ${writtenBytes} of ${expectedBytes} bytes`);
		}
		const file = Bun.file(tempPath);
		if (file.size !== expectedBytes) {
			throw new Error(`Artifact size mismatch: found ${file.size} of ${expectedBytes} bytes`);
		}
		await file.slice(0, Math.min(expectedBytes, 1)).arrayBuffer();
		await replaceFileAtomically(tempPath, path);
	} catch (error) {
		// Best-effort cleanup: the write or publication error is the one to report.
		await fs.rm(tempPath, { force: true }).catch(cleanupError => {
			logger.warn("Failed to remove staged artifact", { tempPath, error: toError(cleanupError).message });
		});
		throw error;
	}
	return expectedBytes;
}

/**
 * Spill surface shared by a session and the subagents that adopt its manager.
 * {@link ArtifactManager} implements it on the owning thread; a subagent worker
 * holds a remote implementation whose ids come from the owner
 * (`thread/services/runtime-remote.ts`), so ids stay unique across the tree.
 */
export interface ArtifactManagerApi {
	/** The `local://` root spills live in; may not exist until the first spill is saved. */
	readonly dir: string;
	/**
	 * The owning session's directory (`<session>` beside `<session>.jsonl`), which
	 * `getArtifactsDir()` and `resolveLocalRoot` key off; null without a session file.
	 */
	readonly sessionDir: string | null;
	/** Claim the next spill id and its file without writing content. */
	allocatePath(toolType?: string): Promise<{ id: string; path: string }>;
	/** Save `content` as a new spill; returns its id. */
	save(content: string, toolType?: string): Promise<string>;
	exists(id: string): Promise<boolean>;
	/** Full path of a spill file, or null when it does not exist. */
	getPath(id: string): Promise<string | null>;
}

/**
 * Manages spill storage for a session.
 *
 * Spills get sequential ids at the session's `local://` root. That root is
 * shared with the agent's own `local://` writes, so each id's file is claimed
 * exclusively before content lands: a model-written `7.log` is skipped, never
 * clobbered. The directory is created lazily on first write.
 *
 * Subagents do not own their own `ArtifactManager`. The parent's instance is
 * adopted via `SessionManager.adoptArtifactManager`, so the whole parent +
 * subagent tree shares one id space and one root.
 */
export class ArtifactManager implements ArtifactManagerApi {
	#nextId = 0;
	readonly #dir: string;
	readonly #sessionDir: string | null;
	#dirCreated = false;
	#initPromise: Promise<void> | null = null;
	readonly #ready: Promise<void> | undefined;
	readonly #capturedFileBytes = new Map<string, number>();
	readonly #reservedCaptureBytes = new Map<string, number>();
	readonly #semanticIds = new Set<string>();
	static readonly #SEMANTIC_MANIFEST = ".semantic-artifacts.json";
	/**
	 * @param dir The `local://` root that holds spill files. Created lazily on first save.
	 * @param sessionDir The owning session's directory, carried for adopting subagents.
	 * @param ready Settles once `dir` is seeded (a session move copying the previous
	 *   session's files in the background). Id scans and lookups wait for it,
	 *   so new ids never collide with copied ones. Must not reject.
	 */
	constructor(dir: string, sessionDir: string | null = null, ready?: Promise<void>) {
		this.#dir = dir;
		this.#sessionDir = sessionDir;
		this.#ready = ready;
	}

	get dir(): string {
		return this.#dir;
	}

	get sessionDir(): string | null {
		return this.#sessionDir;
	}

	async #ensureDir(): Promise<void> {
		await this.#ready;
		if (!this.#dirCreated) {
			await fs.mkdir(this.#dir, { recursive: true });
			this.#dirCreated = true;
		}
		// Memoize the first-use scan so it runs exactly once. Concurrent callers
		// share the in-flight promise instead of each re-seeding #nextId across
		// the readdir yield in #scanExistingIds (which would hand duplicate ids).
		this.#initPromise ??= this.#scanExistingIds();
		await this.#initPromise;
	}

	/** Start ids past every `<N>.log` already at the root, so a resumed session never reuses one. */
	async #scanExistingIds(): Promise<void> {
		try {
			const raw = await fs.readFile(path.join(this.#dir, ArtifactManager.#SEMANTIC_MANIFEST), "utf8");
			const parsed: unknown = JSON.parse(raw);
			if (Array.isArray(parsed)) {
				for (const id of parsed) {
					if (typeof id === "string" && id.length > 0) this.#semanticIds.add(id);
				}
			}
		} catch {}
		const dirFiles = await this.#listFiles();
		let maxId = -1;
		for (const file of dirFiles) {
			const id = spillIdOfFileName(file);
			if (id !== undefined && id > maxId) maxId = id;
		}
		for (const file of dirFiles) {
			const match = file.match(/^(\d+)\.([A-Za-z0-9_-]+)\.log$/);
			if (match && SEMANTIC_ARTIFACT_TOOL_TYPES[match[2]]) continue;
			const id = spillIdOfFileName(file);
			if (id === undefined || this.#semanticIds.has(String(id))) continue;
			const fullPath = path.resolve(this.#dir, file);
			if (this.#capturedFileBytes.has(fullPath)) continue;
			const size = Bun.file(fullPath).size;
			if (Number.isFinite(size) && size > 0) {
				this.#capturedFileBytes.set(fullPath, size);
			}
		}
		this.#nextId = maxId + 1;
	}

	#markSemanticId(id: string): void {
		if (this.#semanticIds.has(id)) return;
		this.#semanticIds.add(id);
		try {
			fsSync.mkdirSync(this.#dir, { recursive: true });
			fsSync.writeFileSync(
				path.join(this.#dir, ArtifactManager.#SEMANTIC_MANIFEST),
				JSON.stringify([...this.#semanticIds]),
			);
		} catch {}
	}

	/** Ensure the artifact directory and existing capture-log accounting are initialized. */
	async ensureInitialized(): Promise<void> {
		await this.#ensureDir();
	}

	/** Total bytes persisted or reserved for tool capture logs in this session. */
	getCapturedLogBytes(): number {
		let total = 0;
		for (const bytes of this.#capturedFileBytes.values()) total += bytes;
		for (const bytes of this.#reservedCaptureBytes.values()) total += bytes;
		return total;
	}

	/** Remaining session capture-log byte budget, or `undefined` when `sessionMaxBytes <= 0` (unbounded). */
	getRemainingCaptureBudgetBytes(sessionMaxBytes: number): number | undefined {
		if (sessionMaxBytes <= 0) return undefined;
		return Math.max(0, sessionMaxBytes - this.getCapturedLogBytes());
	}

	/** True when a positive session capture-log budget is configured and already exhausted. */
	isCaptureBudgetExhausted(sessionMaxBytes: number): boolean {
		return sessionMaxBytes > 0 && this.getCapturedLogBytes() >= sessionMaxBytes;
	}

	/** Reserve in-flight capture bytes for a streaming sink before its final size is known. */
	reserveCaptureBytes(filePath: string, bytes: number): void {
		const key = path.resolve(filePath);
		if (bytes > 0) {
			this.#reservedCaptureBytes.set(key, Math.max(0, bytes));
		} else {
			this.#reservedCaptureBytes.delete(key);
		}
	}

	/** Release an in-flight reservation and record the final on-disk byte size for `filePath`. */
	recordCapturedArtifact(filePath: string, bytes: number): void {
		const key = path.resolve(filePath);
		this.#reservedCaptureBytes.delete(key);
		if (bytes > 0) {
			this.#capturedFileBytes.set(key, bytes);
		} else {
			this.#capturedFileBytes.delete(key);
		}
	}
	/** Record captured bytes for a persisted `{id}.{toolType}.log` artifact id. */
	recordCapturedById(id: string, toolType: string, bytes: number): void {
		if (SEMANTIC_ARTIFACT_TOOL_TYPES[sanitizeToolType(toolType)]) {
			this.#markSemanticId(id);
			return;
		}
		this.recordCapturedArtifact(path.join(this.#dir, spillFileName(id)), bytes);
	}

	/** Record captured bytes (keyed by `filePath` when provided to prevent double-counting). */
	recordCapturedBytes(bytes: number, filePath?: string): void {
		if (filePath) {
			this.recordCapturedArtifact(filePath, bytes);
			return;
		}
		if (bytes > 0) {
			this.#capturedFileBytes.set(`__capture_${this.#nextId}_${this.#capturedFileBytes.size}`, bytes);
		}
	}
	/**
	 * Claim the next free spill id: create its file exclusively (`wx`), bumping
	 * past any `<N>.log` that appeared since the scan. The empty placeholder is
	 * replaced atomically by {@link writeArtifact}.
	 */
	async allocatePath(toolType?: string): Promise<{ id: string; path: string }> {
		await this.#ensureDir();
		for (;;) {
			const id = String(this.#nextId++);
			const filePath = path.join(this.#dir, spillFileName(id));
			try {
				const handle = await fs.open(filePath, "wx");
				await handle.close();
				if (toolType && SEMANTIC_ARTIFACT_TOOL_TYPES[sanitizeToolType(toolType)]) {
					this.#markSemanticId(id);
				}
				return { id, path: filePath };
			} catch (err) {
				if (!isEexist(err)) throw err;
			}
		}
	}

	/** Save content as a new spill and return its id. */
	async save(content: string, toolType?: string): Promise<string> {
		const { id, path: artifactPath } = await this.allocatePath(toolType);
		await writeArtifact(artifactPath, content);
		return id;
	}

	async exists(id: string): Promise<boolean> {
		return (await this.getPath(id)) !== null;
	}

	async #listFiles(): Promise<string[]> {
		await this.#ready;
		try {
			return await fs.readdir(this.#dir);
		} catch {
			return [];
		}
	}

	/** Full path of spill `id`, or null when its file does not exist. */
	async getPath(id: string): Promise<string | null> {
		await this.#ready;
		const filePath = path.join(this.#dir, spillFileName(id));
		try {
			return (await fs.stat(filePath)).isFile() ? filePath : null;
		} catch {
			return null;
		}
	}
}
