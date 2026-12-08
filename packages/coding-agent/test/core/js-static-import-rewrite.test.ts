import { describe, expect, it } from "bun:test";

import { rewriteImports, wrapCode } from "@reverse/coding-agent/eval/js/context-manager";
import { indirectEval } from "@reverse/coding-agent/eval/js/shared/indirect-eval";

// Test fixtures embed user-supplied `import(...)` syntax that the rewriter must
// transform. The strings are split so static-analysis heuristics don't read them
// as real imports in this file.
const IMPORT = "import";
const dyn = (rest: string) => `${IMPORT}${rest}`;

// Dynamic `import(...)` callees are swapped for a shim that prefers the worker-injected
// `__reverse_import__` helper but falls back to native dynamic import. The fallback matters:
// puppeteer serializes functions with `Function.prototype.toString()` and re-evaluates
// them inside the browser page, where the helper global does not exist.
const SHIM = '(typeof __reverse_import__ === "function" ? __reverse_import__ : (s, o) => import(s, o))';
const H = "await __reverse_import__";

const REWRITE_CASES: Array<[string, string[], string[], string[]]> = [
	[
		"every static import form",
		[
			`${IMPORT} foo from "bar";`,
			`${IMPORT} { a1, b1 as c1 } from "named";`,
			`${IMPORT} * as ns from "space";`,
			`${IMPORT} d2, * as ns2 from "both";`,
			`${IMPORT} d3, { e3 as f3 } from "mixed";`,
			`${IMPORT} "polyfill";`,
			`${IMPORT} data from "./d.json" with { type: "json" };`,
		],
		[
			`${H}("bar")`,
			`${H}("named")`,
			"b1: c1",
			`const ns = ${H}("space")`,
			`const ns2 = ${H}("both")`,
			"const d2 = ns2.default",
			`${H}("mixed")`,
			"default: d3",
			"e3: f3",
			`${H}("polyfill")`,
			`${H}("./d.json", { with: { type: "json" } })`,
			"const data =",
		],
		[`${IMPORT} foo from "bar"`],
	],
	[
		"dynamic import() calls to the shim",
		[
			`const m = await ${dyn('("./foo.ts")')};`,
			`const j = await ${dyn('("./d.json", { with: { type: "json" } })')};`,
			`Promise.all([${dyn('("./a.ts")')}, ${dyn('("./b.ts")')}]).then(([a, b]) => a.run(b));`,
			`const s = await ${dyn("(spec)")};`,
		],
		[
			`await ${SHIM}("./foo.ts")`,
			`${SHIM}("./d.json", { with: { type: "json" } })`,
			`${SHIM}("./a.ts")`,
			`${SHIM}("./b.ts")`,
			`${SHIM}(spec)`,
		],
		[dyn('("./foo.ts")'), dyn('("./a.ts")')],
	],
	[
		"real imports but not look-alikes in templates, comments, or line-continued strings",
		[
			`${IMPORT} a from "alpha";`,
			"const code = `",
			`${IMPORT} b from "beta";`,
			"export const bar = b + 1;",
			"`;",
			`/*\n${IMPORT} c from "comment";\n*/`,
			`const str = "${IMPORT} d from \\\n'string'";`,
			`${IMPORT} e from "gamma";`,
		],
		[`${H}("alpha")`, `${H}("gamma")`, `${IMPORT} b from "beta";`, `${IMPORT} c from "comment";`],
		[`${H}("beta")`, `${H}("comment")`, `${H}("string")`, "__reverse_import__('"],
	],
];

describe("rewriteImports", () => {
	it.each(REWRITE_CASES)("rewrites %s", async (_label, lines, present, absent) => {
		const out = await rewriteImports(lines.join("\n"));
		for (const text of present) expect(out).toContain(text);
		for (const text of absent) expect(out).not.toContain(text);
	});

	it("returns unparseable input unchanged so the VM surfaces the syntax error", async () => {
		const code = `${IMPORT} { foo from broken syntax 'unterminated`;
		expect(await rewriteImports(code)).toBe(code);
	});

	it("does not let a source filename inject executable lines", () => {
		expect(indirectEval("40 + 2", 'cell.js\nthrow new Error("filename executed")')).toBe(42);
	});

	it("routes dynamic import through the helper when present and native import when serialized into a foreign realm", async () => {
		const out = await rewriteImports(`const load = async () => await ${dyn('("node:path")')}; load;`);
		const globals = globalThis as Record<string, unknown>;
		const original = Object.getOwnPropertyDescriptor(globals, "__reverse_import__");
		// Worker realm: helper global exists, call must route through it.
		const seen: string[] = [];
		globals.__reverse_import__ = async (source: string) => {
			seen.push(source);
			return { stubbed: true };
		};
		try {
			const load = indirectEval(out) as () => Promise<{ stubbed?: boolean }>;
			expect((await load()).stubbed).toBe(true);
			expect(seen).toEqual(["node:path"]);
			// Page realm: puppeteer ships `load.toString()` to a realm without the helper —
			// the shim must fall back to native dynamic import instead of throwing.
			const serialized = indirectEval(`(${load.toString()})`) as () => Promise<{ join: unknown }>;
			delete globals.__reverse_import__;
			expect(typeof (await serialized()).join).toBe("function");
		} finally {
			delete globals.__reverse_import__;
			if (original) Object.defineProperty(globals, "__reverse_import__", original);
		}
	});

	it.each([
		[
			"trailing empty statements",
			"await Promise.resolve(1);;",
			"__reverse_set_final_expr__((await Promise.resolve(1)))",
		],
		[
			"type-only imports and top-level return",
			`${IMPORT} type { Thing } from "./types";\nreturn 42;`,
			"__reverse_set_final_expr__(42)",
		],
	])("wrapCode captures the final expression despite %s", async (_label, code, expected) => {
		const wrapped = await wrapCode(code);
		expect(wrapped.finalExpressionReturned).toBe(true);
		expect(wrapped.source).toContain(expected);
		expect(wrapped.source).not.toContain(`${IMPORT} type`);
	});
});

// Cross-cell persistence: cells run through indirect eval, so bindings survive only if
// they land on globalThis. Cells with top-level `await` run inside an async IIFE, where
// declarations are function-scoped — wrapCode must publish them back to the global object
// or the next cell sees ReferenceError.
describe("wrapCode cross-cell persistence", () => {
	/** Runs `code` as an async-wrapped cell, then `check`, deleting `globals` afterwards. */
	async function runAsyncCell(code: string, globals: string[], check: () => unknown) {
		const wrapped = await wrapCode(`await Promise.resolve();\n${code}`);
		expect(wrapped.asyncWrapped).toBe(true);
		try {
			await indirectEval(wrapped.source);
			await check();
		} finally {
			for (const name of globals) Reflect.deleteProperty(globalThis, name);
		}
	}

	it("publishes function declarations, consts, and vars with closures bound to the retained globals", () =>
		runAsyncCell(
			`async function reverseFn(n) { return (await Promise.resolve(n)) + 1; }
const reverseTotal = await reverseFn(41);
var reverseClosureTotal = 42;
function reverseClosureAnswer() { return reverseClosureTotal; }`,
			["reverseFn", "reverseTotal", "reverseClosureAnswer", "reverseClosureTotal"],
			async () => {
				expect(await indirectEval("reverseFn(1)")).toBe(2);
				expect(indirectEval("[reverseTotal, reverseClosureAnswer()]")).toEqual([42, 42]);
				indirectEval("reverseClosureTotal += 1;");
				expect(indirectEval("[reverseClosureTotal, reverseClosureAnswer()]")).toEqual([43, 43]);
			},
		));

	it("retains nested var bindings without exposing block lexicals, function locals, or catch parameters", () =>
		runAsyncCell(
			`if (true) { var reverseBranchVar = 47; let reverseBlockLet = 12; }
if (false) { var reverseSkippedVar = 1; }
function nested() { var reverseLocalVar = 9; return reverseLocalVar; }
function readBranch() { return reverseBranchVar; }
if (nested() !== 9) throw new Error("function local was lost");
for (var reverseLoopIndex = 0; reverseLoopIndex < 2; reverseLoopIndex++) {}
for (var reverseLoopItem of [3, 5]) {}
for (var reverseLoopKey in { a: 1 }) {}
try { throw 0; } catch (reverseCaught) { var reverseCaught = 1; var reverseAfterCatch = reverseCaught + 1; }`,
			"reverseBranchVar reverseSkippedVar nested readBranch reverseLoopIndex reverseLoopItem reverseLoopKey reverseCaught reverseAfterCatch".split(
				" ",
			),
			() => {
				const retained = "[reverseBranchVar, reverseLoopIndex, reverseLoopItem, reverseLoopKey, reverseAfterCatch]";
				expect(indirectEval(retained)).toEqual([47, 2, 5, "a", 2]);
				const hidden =
					"[typeof reverseSkippedVar, typeof reverseBlockLet, typeof reverseLocalVar, typeof reverseCaught]";
				expect(indirectEval(hidden)).toEqual(Array(4).fill("undefined"));
				// Hoisted-but-unassigned vars still exist on the global object.
				expect([Reflect.has(globalThis, "reverseSkippedVar"), Reflect.has(globalThis, "reverseCaught")]).toEqual([
					true,
					true,
				]);
				indirectEval("reverseBranchVar = 48");
				expect(indirectEval("readBranch()")).toBe(48);
			},
		));
});
