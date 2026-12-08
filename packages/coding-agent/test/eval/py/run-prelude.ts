import * as fsSync from "node:fs";
import * as path from "node:path";
import { PythonKernel } from "@reverse/coding-agent/eval/py/kernel";
import { $which, $whichAll } from "@reverse/utils";

/** Run one cell with the same builtin injection and prelude initialization as eval. */
export async function runPrelude(code: string, env: Record<string, string>): Promise<string> {
	let interpreter: string | undefined;
	const envPy = Bun.env.PYTHON?.trim();
	if (envPy) {
		interpreter = $which(envPy) ?? undefined;
		if (!interpreter) {
			try {
				if (fsSync.statSync(envPy).isFile()) interpreter = envPy;
				else if (fsSync.statSync(envPy).isDirectory()) {
					const candidate = path.join(envPy, process.platform === "win32" ? "python.exe" : "python");
					if (fsSync.statSync(candidate).isFile()) interpreter = candidate;
				}
			} catch {}
		}
	}
	if (!interpreter) {
		const candidates = [...$whichAll("python3"), ...$whichAll("python")];
		interpreter = candidates.find(p => !p.toLowerCase().includes("\\windowsapps\\")) ?? candidates[0];
	}
	const kernelEnv =
		process.platform === "win32" && process.env.LOCALAPPDATA && !("LOCALAPPDATA" in env)
			? { LOCALAPPDATA: process.env.LOCALAPPDATA, ...env }
			: env;
	const kernel = await PythonKernel.start({ cwd: process.cwd(), env: kernelEnv, interpreter });
	try {
		let output = "";
		const result = await kernel.execute(code, {
			id: "run",
			timeoutMs: 10_000,
			onChunk: chunk => {
				output += chunk;
			},
		});
		if (result.status !== "ok") throw new Error(result.error?.traceback.join("\n") || output || "Python cell failed");
		return output;
	} finally {
		await kernel.shutdown();
	}
}
