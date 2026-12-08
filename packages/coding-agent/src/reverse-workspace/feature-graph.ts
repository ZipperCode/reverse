import type { Dirent } from "node:fs";
import * as fs from "node:fs/promises";
import * as path from "node:path";
import { archiveFormatFromPath, openArchive, sniffArchiveFormat } from "@reverse/utils/ar";
import { atomicWriteFile, assertWithinPath, deterministicJsonStringify, redactSecrets } from "./atomic";
import { DEFAULT_WORKSPACE_DIR } from "./contracts";

export type FeatureNodeKind =
	| "module"
	| "function"
	| "ipc_channel"
	| "endpoint"
	| "route"
	| "persistence"
	| "component"
	| "native_symbol"
	| "external_module";

export type FeatureEdgeKind =
	| "imports"
	| "contains"
	| "calls"
	| "exposes"
	| "ipc_send"
	| "ipc_handle"
	| "http_call"
	| "navigates"
	| "persists"
	| "jni_binds"
	| "uses_component";

export interface FeatureGraphNode {
	id: string;
	kind: FeatureNodeKind;
	label: string;
	file?: string;
	line?: number;
	end_line?: number;
	meta?: Record<string, unknown>;
}

export interface FeatureGraphEdge {
	from: string;
	to: string;
	kind: FeatureEdgeKind;
	file?: string;
	line?: number;
	meta?: Record<string, unknown>;
}

export interface UnresolvedCallSite {
	file: string;
	line: number;
	kind: "http_call" | "ipc" | "route" | "dynamic_import" | "native";
	expression: string;
}

export interface FeatureGraph {
	graph_id: string;
	platform: "js" | "android";
	target: string;
	built_at: string;
	stats: {
		files_analyzed: number;
		node_count: number;
		edge_count: number;
		unresolved_count: number;
		by_node_kind: Record<string, number>;
		by_edge_kind: Record<string, number>;
	};
	nodes: FeatureGraphNode[];
	edges: FeatureGraphEdge[];
	unresolved: UnresolvedCallSite[];
}

export interface FeatureTracePath {
	nodes: string[];
	edge_kinds: FeatureEdgeKind[];
}

export interface FeatureTraceResult {
	graph_id: string;
	seeds: string[];
	direction: "downstream" | "upstream" | "both";
	max_depth: number;
	matched_seeds: FeatureGraphNode[];
	nodes: FeatureGraphNode[];
	edges: FeatureGraphEdge[];
	paths: FeatureTracePath[];
	touches: {
		endpoints: FeatureGraphNode[];
		ipc_channels: FeatureGraphNode[];
		routes: FeatureGraphNode[];
		persistence: FeatureGraphNode[];
		components: FeatureGraphNode[];
		native_symbols: FeatureGraphNode[];
	};
	unresolved: UnresolvedCallSite[];
	truncated: boolean;
}

interface SourceFileEntry {
	path: string;
	readText: () => Promise<string>;
}

const JS_EXTENSIONS: Record<string, true> = {
	".js": true,
	".mjs": true,
	".cjs": true,
	".ts": true,
	".tsx": true,
	".jsx": true,
};
const ANDROID_SOURCE_EXTENSIONS: Record<string, true> = { ".java": true, ".kt": true, ".smali": true };
const MAX_SCAN_FILE_BYTES = 2 * 1024 * 1024;
const DEFAULT_MAX_FILES = 300;
const MAX_FILES_LIMIT = 2000;
const MAX_DIR_DEPTH = 14;

export function sanitizeGraphId(raw: string): string {
	const cleaned = raw
		.trim()
		.toLowerCase()
		.replace(/[^a-z0-9._-]+/g, "-")
		.replace(/^-+|-+$/g, "");
	if (!cleaned) {
		throw new Error("'graph_id' must contain at least one alphanumeric character.");
	}
	return cleaned;
}

function getLineNumber(text: string, index: number): number {
	let line = 1;
	for (let i = 0; i < index; i++) {
		if (text.charCodeAt(i) === 10) line++;
	}
	return line;
}

function normalizeSlashPath(p: string): string {
	return p.replace(/\\/g, "/").replace(/^\.\//, "");
}

function createGraphAccumulator(graphId: string, platform: "js" | "android", target: string) {
	const nodeMap = new Map<string, FeatureGraphNode>();
	const edgeSet = new Set<string>();
	const edges: FeatureGraphEdge[] = [];
	const unresolved: UnresolvedCallSite[] = [];
	const unresolvedSet = new Set<string>();

	const addNode = (node: FeatureGraphNode) => {
		const existing = nodeMap.get(node.id);
		if (!existing) {
			nodeMap.set(node.id, node);
			return;
		}
		if (!existing.file && node.file) existing.file = node.file;
		if (existing.line === undefined && node.line !== undefined) existing.line = node.line;
		if (existing.end_line === undefined && node.end_line !== undefined) existing.end_line = node.end_line;
		if (node.meta) {
			existing.meta = { ...existing.meta, ...node.meta };
		}
	};

	const addEdge = (edge: FeatureGraphEdge) => {
		const key = `${edge.from}|${edge.kind}|${edge.to}|${edge.file ?? ""}|${edge.line ?? ""}`;
		if (edgeSet.has(key)) return;
		edgeSet.add(key);
		edges.push(edge);
	};

	const addUnresolved = (site: UnresolvedCallSite) => {
		const key = `${site.file}:${site.line}:${site.kind}:${site.expression}`;
		if (unresolvedSet.has(key) || unresolved.length >= 400) return;
		unresolvedSet.add(key);
		unresolved.push({ ...site, expression: redactSecrets(site.expression.slice(0, 120)) });
	};

	const finalize = (filesAnalyzed: number): FeatureGraph => {
		const nodes = [...nodeMap.values()].sort((a, b) => a.id.localeCompare(b.id));
		const sortedEdges = [...edges].sort(
			(a, b) =>
				a.from.localeCompare(b.from) ||
				a.kind.localeCompare(b.kind) ||
				a.to.localeCompare(b.to) ||
				(a.line ?? 0) - (b.line ?? 0),
		);
		const byNodeKind: Record<string, number> = {};
		for (const n of nodes) byNodeKind[n.kind] = (byNodeKind[n.kind] ?? 0) + 1;
		const byEdgeKind: Record<string, number> = {};
		for (const e of sortedEdges) byEdgeKind[e.kind] = (byEdgeKind[e.kind] ?? 0) + 1;
		return {
			graph_id: graphId,
			platform,
			target,
			built_at: new Date().toISOString(),
			stats: {
				files_analyzed: filesAnalyzed,
				node_count: nodes.length,
				edge_count: sortedEdges.length,
				unresolved_count: unresolved.length,
				by_node_kind: byNodeKind,
				by_edge_kind: byEdgeKind,
			},
			nodes,
			edges: sortedEdges,
			unresolved,
		};
	};

	return { addNode, addEdge, addUnresolved, finalize, nodeMap };
}

async function collectSourceFiles(
	targetPath: string,
	extensions: Record<string, true>,
	opts: { includeNodeModules?: boolean; maxFiles?: number; alsoKeepNames?: Record<string, true> } = {},
): Promise<SourceFileEntry[]> {
	const stat = await fs.stat(targetPath);
	const maxFiles = Math.max(1, Math.min(opts.maxFiles ?? DEFAULT_MAX_FILES, MAX_FILES_LIMIT));
	const entries: SourceFileEntry[] = [];

	if (stat.isFile()) {
		const ext = path.extname(targetPath).toLowerCase();
		if (
			Object.hasOwn(extensions, ext) ||
			(opts.alsoKeepNames && Object.hasOwn(opts.alsoKeepNames, path.basename(targetPath)))
		) {
			return [
				{
					path: path.basename(targetPath),
					readText: () => fs.readFile(targetPath, "utf8"),
				},
			];
		}

		// Try archive (.asar / .zip)
		let format = archiveFormatFromPath(targetPath);
		if (!format) {
			const fd = await fs.open(targetPath, "r");
			try {
				const buf = Buffer.alloc(64);
				const { bytesRead } = await fd.read(buf, 0, 64, 0);
				format = sniffArchiveFormat(buf.subarray(0, bytesRead));
			} finally {
				await fd.close();
			}
		}
		if (format) {
			const reader = await openArchive(targetPath);
			for (const item of reader.indexEntries()) {
				if (entries.length >= maxFiles) break;
				if (item.isDirectory || item.size > MAX_SCAN_FILE_BYTES) continue;
				const norm = normalizeSlashPath(item.path);
				if (!opts.includeNodeModules && (norm.includes("node_modules/") || norm.startsWith("node_modules")))
					continue;
				const extName = path.extname(norm).toLowerCase();
				if (
					!Object.hasOwn(extensions, extName) &&
					!(opts.alsoKeepNames && Object.hasOwn(opts.alsoKeepNames, path.basename(norm)))
				) {
					continue;
				}
				const extracted = await reader.readFile(item.path);
				const text = new TextDecoder("utf-8", { fatal: false }).decode(extracted.bytes);
				entries.push({ path: norm, readText: async () => text });
			}
		}
		return entries;
	}

	async function walk(dir: string, relPrefix: string, depth: number): Promise<void> {
		if (depth > MAX_DIR_DEPTH || entries.length >= maxFiles) return;
		let dirents: Dirent[];
		try {
			dirents = await fs.readdir(dir, { withFileTypes: true });
		} catch {
			return;
		}
		dirents.sort((a, b) => a.name.localeCompare(b.name));
		for (const d of dirents) {
			if (entries.length >= maxFiles) break;
			const rel = relPrefix ? `${relPrefix}/${d.name}` : d.name;
			const full = path.join(dir, d.name);
			if (d.isDirectory()) {
				if (!opts.includeNodeModules && d.name === "node_modules") continue;
				if (d.name === ".git" || d.name === ".reverse" || d.name === "dist" || d.name === "build") continue;
				await walk(full, rel, depth + 1);
			} else if (d.isFile()) {
				const extName = path.extname(d.name).toLowerCase();
				if (
					!Object.hasOwn(extensions, extName) &&
					!(opts.alsoKeepNames && Object.hasOwn(opts.alsoKeepNames, d.name))
				)
					continue;
				try {
					const st = await fs.stat(full);
					if (st.size > MAX_SCAN_FILE_BYTES) continue;
					entries.push({
						path: normalizeSlashPath(rel),
						readText: () => fs.readFile(full, "utf8"),
					});
				} catch {
					// Skip unreadable file
				}
			}
		}
	}

	await walk(targetPath, "", 0);
	return entries;
}

interface ParsedFnSpan {
	id: string;
	name: string;
	startLine: number;
	endLine: number;
}

function extractJsFunctions(moduleId: string, filePath: string, text: string): ParsedFnSpan[] {
	const lines = text.split("\n");
	const spans: ParsedFnSpan[] = [];
	const seen = new Set<string>();
	const fnDeclPatterns = [
		/^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(/,
		/^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*=>/,
		/^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s+)?function\b/,
		/^\s*(?:public|private|protected)?\s*(?:static\s+)?(?:async\s+)?([A-Za-z_$][\w$]*)\s*\([^)]*\)\s*(?::\s*[^({]+)?\s*\{/,
	];
	const ignoredKeywords: Record<string, boolean> = Object.assign(Object.create(null), {
		if: true,
		for: true,
		while: true,
		switch: true,
		catch: true,
		constructor: true,
		return: true,
		else: true,
	});

	for (let i = 0; i < lines.length; i++) {
		const lineText = lines[i]!;
		let name: string | undefined;
		for (const pat of fnDeclPatterns) {
			const m = lineText.match(pat);
			if (m?.[1] && !Object.hasOwn(ignoredKeywords, m[1])) {
				name = m[1];
				break;
			}
		}
		if (!name) continue;
		const startLine = i + 1;
		// Estimate endLine via brace balance starting from current line
		let depth = 0;
		let sawOpen = false;
		let endLine = startLine;
		for (let j = i; j < Math.min(lines.length, i + 400); j++) {
			const ln = lines[j]!;
			for (const ch of ln) {
				if (ch === "{") {
					depth++;
					sawOpen = true;
				} else if (ch === "}") {
					depth--;
				}
			}
			endLine = j + 1;
			if (sawOpen && depth <= 0) break;
			if (!sawOpen && j > i && ln.trim().endsWith(";")) break;
		}
		const id = `fn:${filePath}#${name}`;
		if (seen.has(id)) continue;
		seen.add(id);
		spans.push({ id, name, startLine, endLine });
	}
	void moduleId;
	return spans;
}

function resolveRelativeModule(fromFile: string, spec: string, knownModules: Set<string>): string | undefined {
	if (!spec.startsWith(".")) return undefined;
	const base = normalizeSlashPath(path.posix.join(path.posix.dirname(fromFile), spec));
	const candidates = [
		base,
		`${base}.ts`,
		`${base}.tsx`,
		`${base}.js`,
		`${base}.jsx`,
		`${base}.mjs`,
		`${base}.cjs`,
		`${base}/index.ts`,
		`${base}/index.tsx`,
		`${base}/index.js`,
		`${base}/index.jsx`,
	];
	for (const c of candidates) {
		if (knownModules.has(c)) return c;
	}
	return undefined;
}

/**
 * Builds a static cross-module business-feature graph from a JS/TS/Electron directory, file, or .asar/.zip archive.
 */
export async function buildJsFeatureGraph(
	targetPath: string,
	options: { graphId?: string; includeNodeModules?: boolean; maxFiles?: number } = {},
): Promise<FeatureGraph> {
	const files = await collectSourceFiles(targetPath, JS_EXTENSIONS, {
		includeNodeModules: options.includeNodeModules,
		maxFiles: options.maxFiles,
	});
	const graphId = sanitizeGraphId(options.graphId || path.basename(targetPath, path.extname(targetPath)) || "js-app");
	const acc = createGraphAccumulator(graphId, "js", targetPath);

	const fileTexts = new Map<string, string>();
	const knownModules = new Set<string>();
	const moduleFunctions = new Map<string, ParsedFnSpan[]>();
	// Map local identifier -> target node id (for inter-file call resolution)
	const moduleImportedSymbols = new Map<string, Map<string, string>>();

	for (const f of files) {
		const text = await f.readText();
		fileTexts.set(f.path, text);
		knownModules.add(f.path);
		const modId = `mod:${f.path}`;
		acc.addNode({ id: modId, kind: "module", label: f.path, file: f.path, line: 1 });
		const fns = extractJsFunctions(modId, f.path, text);
		moduleFunctions.set(f.path, fns);
		for (const fn of fns) {
			acc.addNode({
				id: fn.id,
				kind: "function",
				label: fn.name,
				file: f.path,
				line: fn.startLine,
				end_line: fn.endLine,
			});
			acc.addEdge({ from: modId, to: fn.id, kind: "contains", file: f.path, line: fn.startLine });
		}
	}

	const enclosingOwner = (filePath: string, line: number): string => {
		const fns = moduleFunctions.get(filePath) ?? [];
		let best: ParsedFnSpan | undefined;
		for (const fn of fns) {
			if (line >= fn.startLine && line <= fn.endLine) {
				if (!best || fn.endLine - fn.startLine <= best.endLine - best.startLine) {
					best = fn;
				}
			}
		}
		return best ? best.id : `mod:${filePath}`;
	};

	// Pass 1: imports & exported symbol map
	for (const [filePath, text] of fileTexts) {
		const modId = `mod:${filePath}`;
		const symMap = new Map<string, string>();
		moduleImportedSymbols.set(filePath, symMap);

		// Named/default ESM imports
		const esmImportRe =
			/\bimport\s+(?:type\s+)?(?:([A-Za-z_$][\w$]*)\s*(?:,\s*)?)?(?:\{([^}]+)\})?\s*from\s*["']([^"']+)["']/g;
		for (const m of text.matchAll(esmImportRe)) {
			const defName = m[1];
			const namedBlock = m[2];
			const spec = m[3]!;
			const line = getLineNumber(text, m.index ?? 0);
			const resolved = resolveRelativeModule(filePath, spec, knownModules);
			if (resolved) {
				const targetModId = `mod:${resolved}`;
				acc.addEdge({ from: modId, to: targetModId, kind: "imports", file: filePath, line });
				const targetFns = moduleFunctions.get(resolved) ?? [];
				const fnByName = new Map(targetFns.map(f => [f.name, f.id]));
				if (defName) {
					symMap.set(defName, fnByName.get(defName) ?? targetModId);
				}
				if (namedBlock) {
					for (const part of namedBlock.split(",")) {
						const cleaned = part.trim().replace(/^type\s+/, "");
						if (!cleaned) continue;
						const [orig, alias] = cleaned.split(/\s+as\s+/).map(s => s.trim());
						const localName = alias || orig;
						if (localName && orig) {
							symMap.set(localName, fnByName.get(orig) ?? targetModId);
						}
					}
				}
			} else {
				const extId = `ext:${spec}`;
				acc.addNode({ id: extId, kind: "external_module", label: spec });
				acc.addEdge({ from: modId, to: extId, kind: "imports", file: filePath, line });
			}
		}

		// CommonJS require(...)
		const cjsRe =
			/(?:(?:const|let|var)\s+(?:([A-Za-z_$][\w$]*)|\{([^}]+)\})\s*=\s*)?require\s*\(\s*["']([^"']+)["']\s*\)/g;
		for (const m of text.matchAll(cjsRe)) {
			const defName = m[1];
			const namedBlock = m[2];
			const spec = m[3]!;
			const line = getLineNumber(text, m.index ?? 0);
			const resolved = resolveRelativeModule(filePath, spec, knownModules);
			if (resolved) {
				const targetModId = `mod:${resolved}`;
				acc.addEdge({ from: modId, to: targetModId, kind: "imports", file: filePath, line });
				const targetFns = moduleFunctions.get(resolved) ?? [];
				const fnByName = new Map(targetFns.map(f => [f.name, f.id]));
				if (defName) symMap.set(defName, fnByName.get(defName) ?? targetModId);
				if (namedBlock) {
					for (const part of namedBlock.split(",")) {
						const [orig, alias] = part
							.trim()
							.split(/\s*:\s*/)
							.map(s => s.trim());
						const localName = alias || orig;
						if (localName && orig) {
							symMap.set(localName, fnByName.get(orig) ?? targetModId);
						}
					}
				}
			} else {
				const extId = `ext:${spec}`;
				acc.addNode({ id: extId, kind: "external_module", label: spec });
				acc.addEdge({ from: modId, to: extId, kind: "imports", file: filePath, line });
			}
		}
	}

	// Pass 2: calls, IPC, HTTP endpoints, routes, persistence, unresolved dynamic targets
	for (const [filePath, text] of fileTexts) {
		const localFns = moduleFunctions.get(filePath) ?? [];
		const localFnMap = new Map(localFns.map(f => [f.name, f.id]));
		const importedMap = moduleImportedSymbols.get(filePath) ?? new Map<string, string>();

		// 2a. Local and imported function calls
		const callRe = /\b([A-Za-z_$][\w$]*)\s*\(/g;
		for (const m of text.matchAll(callRe)) {
			const calleeName = m[1]!;
			const targetId = localFnMap.get(calleeName) ?? importedMap.get(calleeName);
			if (!targetId) continue;
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			if (owner === targetId) continue;
			// Skip function declaration header itself
			const targetFn = localFns.find(f => f.id === targetId);
			if (targetFn && targetFn.startLine === line) continue;
			acc.addEdge({ from: owner, to: targetId, kind: "calls", file: filePath, line });
		}

		// 2b. Electron contextBridge.exposeInMainWorld("api", ...)
		const bridgeRe = /contextBridge\.exposeInMainWorld\s*\(\s*["']([^"']+)["']/g;
		for (const m of text.matchAll(bridgeRe)) {
			const apiName = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			const bridgeId = `ipc:bridge:${apiName}`;
			acc.addNode({ id: bridgeId, kind: "ipc_channel", label: `window.${apiName}`, file: filePath, line });
			acc.addEdge({ from: owner, to: bridgeId, kind: "exposes", file: filePath, line });
		}

		// 2c. IPC send / invoke (literal + dynamic)
		const ipcSendRe =
			/\b(?:ipcRenderer|webContents)\.(invoke|send|sendSync|postMessage)\s*\(\s*(?:(["'`])([^"'`]+)\2|([^,)\n]+))/g;
		for (const m of text.matchAll(ipcSendRe)) {
			const method = m[1]!;
			const literal = m[3];
			const dynamicExpr = m[4];
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			if (literal && !literal.includes("${")) {
				const chId = `ipc:${literal}`;
				acc.addNode({ id: chId, kind: "ipc_channel", label: literal });
				acc.addEdge({ from: owner, to: chId, kind: "ipc_send", file: filePath, line, meta: { method } });
			} else {
				acc.addUnresolved({
					file: filePath,
					line,
					kind: "ipc",
					expression: literal ?? dynamicExpr?.trim() ?? method,
				});
			}
		}

		// 2d. IPC handle / on (literal + dynamic)
		const ipcHandleRe = /\bipcMain\.(handle|handleOnce|on|once)\s*\(\s*(?:(["'`])([^"'`]+)\2|([^,)\n]+))/g;
		for (const m of text.matchAll(ipcHandleRe)) {
			const method = m[1]!;
			const literal = m[3];
			const dynamicExpr = m[4];
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			if (literal && !literal.includes("${")) {
				const chId = `ipc:${literal}`;
				acc.addNode({ id: chId, kind: "ipc_channel", label: literal });
				// Flow goes ipc_channel -> handler owner so tracing from renderer -> ipc_channel -> main handler works!
				acc.addEdge({ from: chId, to: owner, kind: "ipc_handle", file: filePath, line, meta: { method } });
			} else {
				acc.addUnresolved({
					file: filePath,
					line,
					kind: "ipc",
					expression: literal ?? dynamicExpr?.trim() ?? method,
				});
			}
		}

		// 2e. HTTP / WebSocket endpoints
		const fetchRe = /\bfetch\s*\(\s*(?:(["'`])([^"'`]+)\1|([^,)\n]+))/g;
		for (const m of text.matchAll(fetchRe)) {
			const literal = m[2];
			const dynamicExpr = m[3];
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			if (literal && !literal.includes("${")) {
				const epId = `endpoint:${literal}`;
				acc.addNode({ id: epId, kind: "endpoint", label: literal, meta: { client: "fetch" } });
				acc.addEdge({ from: owner, to: epId, kind: "http_call", file: filePath, line });
			} else {
				acc.addUnresolved({
					file: filePath,
					line,
					kind: "http_call",
					expression: `fetch(${(literal ?? dynamicExpr ?? "").trim()})`,
				});
			}
		}

		const axiosRe =
			/\b(?:axios|httpClient|apiClient|client)\.(get|post|put|delete|patch|request)\s*\(\s*(?:(["'`])([^"'`]+)\2|([^,)\n]+))/g;
		for (const m of text.matchAll(axiosRe)) {
			const verb = m[1]!.toUpperCase();
			const literal = m[3];
			const dynamicExpr = m[4];
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			if (literal && !literal.includes("${")) {
				const label = `${verb} ${literal}`;
				const epId = `endpoint:${label}`;
				acc.addNode({ id: epId, kind: "endpoint", label, meta: { method: verb, url: literal } });
				acc.addEdge({ from: owner, to: epId, kind: "http_call", file: filePath, line, meta: { method: verb } });
			} else {
				acc.addUnresolved({
					file: filePath,
					line,
					kind: "http_call",
					expression: `${verb} ${(literal ?? dynamicExpr ?? "").trim()}`,
				});
			}
		}

		const wsRe = /new\s+WebSocket\s*\(\s*(?:(["'`])([^"'`]+)\1|([^,)\n]+))/g;
		for (const m of text.matchAll(wsRe)) {
			const literal = m[2];
			const dynamicExpr = m[3];
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			if (literal && !literal.includes("${")) {
				const epId = `endpoint:WS ${literal}`;
				acc.addNode({ id: epId, kind: "endpoint", label: `WS ${literal}`, meta: { protocol: "ws", url: literal } });
				acc.addEdge({ from: owner, to: epId, kind: "http_call", file: filePath, line, meta: { protocol: "ws" } });
			} else {
				acc.addUnresolved({
					file: filePath,
					line,
					kind: "http_call",
					expression: `WebSocket(${(literal ?? dynamicExpr ?? "").trim()})`,
				});
			}
		}

		// 2f. Routes (client navigation + JSX Route + express/koa/fastify routes)
		const routePatterns = [
			/\b(?:router\.push|router\.replace|navigate|history\.push)\s*\(\s*["']([^"']+)["']/g,
			/<Route\b[^>]*\bpath\s*=\s*["']([^"']+)["']/g,
			/\b(?:app|router)\.(get|post|put|delete|patch|use)\s*\(\s*["'](\/[^"']*)["']/g,
		];
		for (const re of routePatterns) {
			for (const m of text.matchAll(re)) {
				const routePath = m[2] ?? m[1]!;
				const line = getLineNumber(text, m.index ?? 0);
				const owner = enclosingOwner(filePath, line);
				const routeId = `route:${routePath}`;
				acc.addNode({ id: routeId, kind: "route", label: routePath });
				acc.addEdge({ from: owner, to: routeId, kind: "navigates", file: filePath, line });
			}
		}

		// 2g. Persistence touchpoints
		const storageRe = /\b(localStorage|sessionStorage)\.(getItem|setItem|removeItem)\s*\(\s*["']([^"']+)["']/g;
		for (const m of text.matchAll(storageRe)) {
			const store = m[1]!;
			const op = m[2]!;
			const key = m[3]!;
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			const pId = `persist:${store}:${key}`;
			acc.addNode({ id: pId, kind: "persistence", label: `${store}[${key}]`, meta: { store, key } });
			acc.addEdge({ from: owner, to: pId, kind: "persists", file: filePath, line, meta: { op } });
		}

		const idbRe = /\bindexedDB\.open\s*\(\s*["']([^"']+)["']/g;
		for (const m of text.matchAll(idbRe)) {
			const dbName = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			const pId = `persist:indexedDB:${dbName}`;
			acc.addNode({
				id: pId,
				kind: "persistence",
				label: `indexedDB:${dbName}`,
				meta: { store: "indexedDB", dbName },
			});
			acc.addEdge({ from: owner, to: pId, kind: "persists", file: filePath, line });
		}

		const fsPersistRe =
			/\b(?:fs|fsPromises)\.(readFile|writeFile|readFileSync|writeFileSync|appendFile)\s*\(\s*["']([^"']+)["']/g;
		for (const m of text.matchAll(fsPersistRe)) {
			const op = m[1]!;
			const fileRef = m[2]!;
			const line = getLineNumber(text, m.index ?? 0);
			const owner = enclosingOwner(filePath, line);
			const pId = `persist:fs:${fileRef}`;
			acc.addNode({ id: pId, kind: "persistence", label: `fs:${fileRef}`, meta: { store: "fs", path: fileRef } });
			acc.addEdge({ from: owner, to: pId, kind: "persists", file: filePath, line, meta: { op } });
		}
	}

	return acc.finalize(fileTexts.size);
}

/**
 * Builds a static feature graph from a decompiled Android directory (AndroidManifest.xml + .java/.kt/.smali)
 * or an android_package_inspect JSON inventory file.
 */
export async function buildAndroidFeatureGraph(
	targetPath: string,
	options: { graphId?: string; maxFiles?: number } = {},
): Promise<FeatureGraph> {
	const graphId = sanitizeGraphId(
		options.graphId || path.basename(targetPath, path.extname(targetPath)) || "android-app",
	);
	const acc = createGraphAccumulator(graphId, "android", targetPath);

	const st = await fs.stat(targetPath);
	// Support pre-exported JSON manifest/inventory
	if (st.isFile() && targetPath.toLowerCase().endsWith(".json")) {
		const raw = JSON.parse(await fs.readFile(targetPath, "utf8")) as Record<string, unknown>;
		const pkg = typeof raw.packageName === "string" ? raw.packageName : graphId;
		const modId = `mod:${pkg}`;
		acc.addNode({ id: modId, kind: "module", label: pkg });

		const components = [
			...((Array.isArray(raw.activities) ? raw.activities : []) as Array<string | Record<string, unknown>>).map(
				c => ({
					kind: "activity",
					item: c,
				}),
			),
			...((Array.isArray(raw.services) ? raw.services : []) as Array<string | Record<string, unknown>>).map(c => ({
				kind: "service",
				item: c,
			})),
			...((Array.isArray(raw.receivers) ? raw.receivers : []) as Array<string | Record<string, unknown>>).map(c => ({
				kind: "receiver",
				item: c,
			})),
			...((Array.isArray(raw.providers) ? raw.providers : []) as Array<string | Record<string, unknown>>).map(c => ({
				kind: "provider",
				item: c,
			})),
		];
		for (const { kind, item } of components) {
			const name = typeof item === "string" ? item : String(item.name ?? "unknown");
			const compId = `component:${name}`;
			acc.addNode({ id: compId, kind: "component", label: name, meta: { component_type: kind } });
			acc.addEdge({ from: modId, to: compId, kind: "uses_component" });
		}
		if (Array.isArray(raw.nativeLibs)) {
			for (const lib of raw.nativeLibs) {
				const name = typeof lib === "string" ? lib : String((lib as Record<string, unknown>).name ?? lib);
				const natId = `native:${name}`;
				acc.addNode({ id: natId, kind: "native_symbol", label: name });
				acc.addEdge({ from: modId, to: natId, kind: "jni_binds" });
			}
		}
		return acc.finalize(1);
	}

	const files = await collectSourceFiles(targetPath, ANDROID_SOURCE_EXTENSIONS, {
		maxFiles: options.maxFiles,
		alsoKeepNames: { "AndroidManifest.xml": true },
	});

	for (const f of files) {
		const text = await f.readText();
		const baseName = path.basename(f.path);

		if (baseName === "AndroidManifest.xml") {
			const manifestId = `mod:${f.path}`;
			acc.addNode({ id: manifestId, kind: "module", label: f.path, file: f.path, line: 1 });
			const compRe = /<(activity|service|receiver|provider)\b[^>]*android:name="([^"]+)"/g;
			for (const m of text.matchAll(compRe)) {
				const compType = m[1]!;
				const compName = m[2]!;
				const line = getLineNumber(text, m.index ?? 0);
				const compId = `component:${compName}`;
				acc.addNode({
					id: compId,
					kind: "component",
					label: compName,
					file: f.path,
					line,
					meta: { component_type: compType },
				});
				acc.addEdge({ from: manifestId, to: compId, kind: "uses_component", file: f.path, line });
			}
			// Deep link schemes/hosts
			const deepLinkRe = /<data\b[^>]*android:scheme="([^"]+)"(?:[^>]*android:host="([^"]+)")?/g;
			for (const m of text.matchAll(deepLinkRe)) {
				const scheme = m[1]!;
				const host = m[2] ?? "";
				const routeLabel = host ? `${scheme}://${host}` : `${scheme}://`;
				const line = getLineNumber(text, m.index ?? 0);
				const routeId = `route:${routeLabel}`;
				acc.addNode({ id: routeId, kind: "route", label: routeLabel, file: f.path, line });
				acc.addEdge({ from: manifestId, to: routeId, kind: "navigates", file: f.path, line });
			}
			continue;
		}

		// Java / Kotlin / Smali class node
		const classMatch =
			text.match(/\b(?:class|interface|object)\s+([A-Za-z_$][\w$]*)/) ?? text.match(/^\.class\s+[^L]*L([^;]+);/m);
		const className = classMatch?.[1]?.replace(/\//g, ".") || path.basename(f.path, path.extname(f.path));
		const modId = `mod:${f.path}`;
		acc.addNode({ id: modId, kind: "module", label: className, file: f.path, line: 1 });

		// Retrofit / OkHttp endpoints: @GET("..."), @POST("..."), .url("https://...")
		const retrofitRe = /@(GET|POST|PUT|DELETE|PATCH)\s*\(\s*"([^"]+)"\s*\)/g;
		for (const m of text.matchAll(retrofitRe)) {
			const verb = m[1]!;
			const url = m[2]!;
			const line = getLineNumber(text, m.index ?? 0);
			const epId = `endpoint:${verb} ${url}`;
			acc.addNode({ id: epId, kind: "endpoint", label: `${verb} ${url}`, meta: { method: verb, url } });
			acc.addEdge({ from: modId, to: epId, kind: "http_call", file: f.path, line });
		}
		const okHttpUrlRe = /\.url\s*\(\s*"(https?:\/\/[^"]+)"\s*\)/g;
		for (const m of text.matchAll(okHttpUrlRe)) {
			const url = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const epId = `endpoint:${url}`;
			acc.addNode({ id: epId, kind: "endpoint", label: url });
			acc.addEdge({ from: modId, to: epId, kind: "http_call", file: f.path, line });
		}

		// Intent / startActivity navigation
		const intentRe = /\bnew\s+Intent\s*\([^,]+,\s*([A-Za-z_$][\w$.]*)\.class\s*\)/g;
		for (const m of text.matchAll(intentRe)) {
			const targetClass = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const compId = `component:${targetClass}`;
			acc.addNode({ id: compId, kind: "component", label: targetClass });
			acc.addEdge({ from: modId, to: compId, kind: "navigates", file: f.path, line });
		}

		// JNI native methods & System.loadLibrary
		const loadLibRe = /System\.loadLibrary\s*\(\s*"([^"]+)"\s*\)/g;
		for (const m of text.matchAll(loadLibRe)) {
			const libName = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const natId = `native:lib${libName}.so`;
			acc.addNode({ id: natId, kind: "native_symbol", label: `lib${libName}.so` });
			acc.addEdge({ from: modId, to: natId, kind: "jni_binds", file: f.path, line });
		}
		const nativeFnRe = /\b(?:native|external)\s+(?:[A-Za-z_$][\w$<>[\]]*\s+)+([A-Za-z_$][\w$]*)\s*\(/g;
		for (const m of text.matchAll(nativeFnRe)) {
			const fnName = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const natId = `native:${className}.${fnName}`;
			acc.addNode({ id: natId, kind: "native_symbol", label: `${className}.${fnName}`, file: f.path, line });
			acc.addEdge({ from: modId, to: natId, kind: "jni_binds", file: f.path, line });
		}

		// SharedPreferences / SQLite / Room persistence
		const prefsRe = /\bgetSharedPreferences\s*\(\s*"([^"]+)"/g;
		for (const m of text.matchAll(prefsRe)) {
			const prefName = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const pId = `persist:SharedPreferences:${prefName}`;
			acc.addNode({
				id: pId,
				kind: "persistence",
				label: `SharedPreferences:${prefName}`,
				meta: { store: "SharedPreferences", name: prefName },
			});
			acc.addEdge({ from: modId, to: pId, kind: "persists", file: f.path, line });
		}
		const roomRe = /@Entity\s*\(\s*tableName\s*=\s*"([^"]+)"/g;
		for (const m of text.matchAll(roomRe)) {
			const table = m[1]!;
			const line = getLineNumber(text, m.index ?? 0);
			const pId = `persist:sqlite:${table}`;
			acc.addNode({ id: pId, kind: "persistence", label: `sqlite:${table}`, meta: { store: "sqlite", table } });
			acc.addEdge({ from: modId, to: pId, kind: "persists", file: f.path, line });
		}
	}

	return acc.finalize(files.length);
}

/**
 * Bounded BFS causal flow trace over a built FeatureGraph.
 */
export function traceFeatureFlow(
	graph: FeatureGraph,
	options: {
		seeds: string[];
		direction?: "downstream" | "upstream" | "both";
		maxDepth?: number;
		maxNodes?: number;
	},
): FeatureTraceResult {
	const direction = options.direction ?? "both";
	const maxDepth = Math.max(1, Math.min(options.maxDepth ?? 6, 20));
	const maxNodes = Math.max(1, Math.min(options.maxNodes ?? 80, 500));

	const nodeById = new Map(graph.nodes.map(n => [n.id, n]));
	const outgoing = new Map<string, FeatureGraphEdge[]>();
	const incoming = new Map<string, FeatureGraphEdge[]>();
	for (const edge of graph.edges) {
		const outList = outgoing.get(edge.from) ?? [];
		outList.push(edge);
		outgoing.set(edge.from, outList);

		const inList = incoming.get(edge.to) ?? [];
		inList.push(edge);
		incoming.set(edge.to, inList);
	}

	const seedPatterns = options.seeds.map(s => s.trim().toLowerCase()).filter(Boolean);
	const matchedSeeds = graph.nodes.filter(n => {
		const hay = `${n.id} ${n.label} ${n.file ?? ""}`.toLowerCase();
		return seedPatterns.some(pat => hay.includes(pat));
	});

	const visited = new Set<string>();
	const queue: Array<{ id: string; depth: number; pathNodes: string[]; pathEdges: FeatureEdgeKind[] }> = [];
	const paths: FeatureTracePath[] = [];
	let truncated = false;

	for (const seed of matchedSeeds) {
		if (visited.size >= maxNodes) {
			truncated = true;
			break;
		}
		visited.add(seed.id);
		queue.push({ id: seed.id, depth: 0, pathNodes: [seed.id], pathEdges: [] });
	}

	const reachedEdges = new Map<string, FeatureGraphEdge>();

	while (queue.length > 0) {
		const cur = queue.shift()!;
		if (cur.depth >= maxDepth) continue;

		const stepEdges: Array<{ nextId: string; edge: FeatureGraphEdge }> = [];
		if (direction === "downstream" || direction === "both") {
			for (const e of outgoing.get(cur.id) ?? []) {
				stepEdges.push({ nextId: e.to, edge: e });
			}
		}
		if (direction === "upstream" || direction === "both") {
			for (const e of incoming.get(cur.id) ?? []) {
				stepEdges.push({ nextId: e.from, edge: e });
			}
		}

		for (const { nextId, edge } of stepEdges) {
			const edgeKey = `${edge.from}|${edge.kind}|${edge.to}`;
			if (visited.has(nextId)) {
				reachedEdges.set(edgeKey, edge);
				continue;
			}
			if (visited.size >= maxNodes) {
				truncated = true;
				break;
			}
			visited.add(nextId);
			reachedEdges.set(edgeKey, edge);
			const nextPathNodes = [...cur.pathNodes, nextId];
			const nextPathEdges = [...cur.pathEdges, edge.kind];
			const targetNode = nodeById.get(nextId);
			if (
				targetNode &&
				["endpoint", "ipc_channel", "route", "persistence", "component", "native_symbol"].includes(
					targetNode.kind,
				) &&
				paths.length < 40
			) {
				paths.push({ nodes: nextPathNodes, edge_kinds: nextPathEdges });
			}
			queue.push({
				id: nextId,
				depth: cur.depth + 1,
				pathNodes: nextPathNodes,
				pathEdges: nextPathEdges,
			});
		}
	}

	const reachedNodes = [...visited]
		.map(id => nodeById.get(id))
		.filter((n): n is FeatureGraphNode => Boolean(n))
		.sort((a, b) => a.id.localeCompare(b.id));

	const reachedFiles = new Set(reachedNodes.map(n => n.file).filter((f): f is string => Boolean(f)));
	const unresolved = graph.unresolved.filter(u => reachedFiles.has(u.file));

	return {
		graph_id: graph.graph_id,
		seeds: options.seeds,
		direction,
		max_depth: maxDepth,
		matched_seeds: matchedSeeds,
		nodes: reachedNodes,
		edges: [...reachedEdges.values()],
		paths,
		touches: {
			endpoints: reachedNodes.filter(n => n.kind === "endpoint"),
			ipc_channels: reachedNodes.filter(n => n.kind === "ipc_channel"),
			routes: reachedNodes.filter(n => n.kind === "route"),
			persistence: reachedNodes.filter(n => n.kind === "persistence"),
			components: reachedNodes.filter(n => n.kind === "component"),
			native_symbols: reachedNodes.filter(n => n.kind === "native_symbol"),
		},
		unresolved,
		truncated,
	};
}

export function getFeatureGraphDir(projectRoot: string, workspacePath = DEFAULT_WORKSPACE_DIR): string {
	return path.join(assertWithinPath(projectRoot, workspacePath), "blueprint", "graphs");
}

export async function saveFeatureGraph(
	projectRoot: string,
	graph: FeatureGraph,
	workspacePath = DEFAULT_WORKSPACE_DIR,
): Promise<{ path: string; relativePath: string }> {
	const dir = getFeatureGraphDir(projectRoot, workspacePath);
	await fs.mkdir(dir, { recursive: true });
	const dest = assertWithinPath(dir, `${sanitizeGraphId(graph.graph_id)}.json`);
	await atomicWriteFile(dest, deterministicJsonStringify(graph));
	return { path: dest, relativePath: path.relative(projectRoot, dest) };
}

export async function loadFeatureGraph(
	projectRoot: string,
	graphId: string,
	workspacePath = DEFAULT_WORKSPACE_DIR,
): Promise<FeatureGraph | null> {
	const dir = getFeatureGraphDir(projectRoot, workspacePath);
	const dest = assertWithinPath(dir, `${sanitizeGraphId(graphId)}.json`);
	try {
		const raw = await fs.readFile(dest, "utf8");
		return JSON.parse(raw) as FeatureGraph;
	} catch {
		return null;
	}
}

export async function listFeatureGraphs(
	projectRoot: string,
	workspacePath = DEFAULT_WORKSPACE_DIR,
): Promise<
	Array<{
		graph_id: string;
		platform: string;
		target: string;
		node_count: number;
		edge_count: number;
		relative_path: string;
	}>
> {
	const dir = getFeatureGraphDir(projectRoot, workspacePath);
	let entries: string[];
	try {
		entries = await fs.readdir(dir);
	} catch {
		return [];
	}
	const out: Array<{
		graph_id: string;
		platform: string;
		target: string;
		node_count: number;
		edge_count: number;
		relative_path: string;
	}> = [];
	for (const name of entries.sort()) {
		if (!name.endsWith(".json") || name.endsWith(".trace.json")) continue;
		try {
			const full = path.join(dir, name);
			const parsed = JSON.parse(await fs.readFile(full, "utf8")) as FeatureGraph;
			out.push({
				graph_id: parsed.graph_id,
				platform: parsed.platform,
				target: parsed.target,
				node_count: parsed.stats.node_count,
				edge_count: parsed.stats.edge_count,
				relative_path: path.relative(projectRoot, full),
			});
		} catch {
			// Skip malformed file
		}
	}
	return out;
}
