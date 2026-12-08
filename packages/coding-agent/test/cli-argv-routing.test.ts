import { describe, expect, test } from "bun:test";
import * as fs from "node:fs/promises";
import * as os from "node:os";
import * as path from "node:path";
import { parseArgs } from "@reverse/coding-agent/cli/args";
import { runSkillCommand, type SkillAction } from "@reverse/coding-agent/cli/skill-cli";
import { resolveCliArgv } from "@reverse/coding-agent/cli-commands";
import { CliUsageError } from "@reverse/utils/cli";
import { APP_NAME } from "@reverse/utils/dirs";

describe("resolveCliArgv", () => {
	test.each([
		["inline global flag before acp (#2970)", ["--approval-mode=yolo", "acp"], ["acp", "--approval-mode=yolo"]],
		["space-form global flag before acp", ["--approval-mode", "yolo", "acp"], ["acp", "--approval-mode", "yolo"]],
		[
			"multiple global flags",
			["--approval-mode=yolo", "--model", "gpt", "acp"],
			["acp", "--approval-mode=yolo", "--model", "gpt"],
		],
		["subcommand-shaped option value", ["--model", "acp"], ["launch", "--model", "acp"]],
		["POSIX separator", ["--", "acp"], ["launch", "--", "acp"]],
		[
			"launch prompt",
			["--approval-mode=yolo", "fix", "the bug"],
			["launch", "--approval-mode=yolo", "fix", "the bug"],
		],
		["top-level maintenance command", ["gc", "--apply"], ["gc", "--apply"]],
		[
			"drops space-form launch flags but keeps trailing command flags (#8891)",
			["--cwd", "/tmp", "setup", "--force"],
			["setup", "--force"],
		],
		["drops inline launch flags", ["--cwd=/tmp", "setup"], ["setup"]],
		["drops multiple launch flags", ["--model", "gpt", "--cwd", "/x", "setup"], ["setup"]],
		["keeps leading command flags", ["-c", "setup"], ["setup", "-c"]],
		[
			"passes overlays to config (#17092)",
			["--config", "o.yml", "--cwd", "/x", "config", "get", "k"],
			["config", "--config", "o.yml", "get", "k"],
		],
		[
			"passes overlays to models (#17092)",
			["--config=o.yml", "models", "--json"],
			["models", "--config=o.yml", "--json"],
		],
		["passes launch flags to acp", ["--cwd", "/x", "acp"], ["acp", "--cwd", "/x"]],
	] as const)("%s", (_name, input, argv) => {
		expect(resolveCliArgv([...input])).toEqual({ argv: [...argv] });
	});

	test("extension-shadowable `--plan` before another flag does not hide a trailing subcommand", () => {
		expect(resolveCliArgv(["--plan", "--cwd", "/tmp", "setup"])).toEqual({ argv: ["setup"] });
		const acpResolved = resolveCliArgv(["--plan", "--model", "opus", "acp"]);
		expect(acpResolved).toEqual({ argv: ["acp", "--plan", "--model", "opus"] });
		if ("argv" in acpResolved) {
			expect(parseArgs(acpResolved.argv.slice(1)).model).toBe("opus");
		}
		expect(resolveCliArgv(["--plan", "acp"])).toEqual({ argv: ["launch", "--plan", "acp"] });
	});
});

describe("resolveCliArgv rejects removed hosted commands before prompt fallback", () => {
	const removed = ["collab", "join", "share", "stream", "clip", "grievances", "update"] as const;

	for (const word of removed) {
		const expectedError = `\`${APP_NAME} ${word}\` is not available; use \`${APP_NAME} launch\` for a prompt.`;

		test(`rejects bare \`${word}\``, () => {
			expect(resolveCliArgv([word])).toEqual({ error: expectedError });
		});

		test(`rejects \`${word}\` with arguments`, () => {
			expect(resolveCliArgv([word, "extra", "args"])).toEqual({ error: expectedError });
		});

		test(`rejects \`${word}\` behind leading launch flags`, () => {
			expect(resolveCliArgv(["--cwd", "/tmp", word])).toEqual({ error: expectedError });
			expect(resolveCliArgv(["--approval-mode=yolo", word, "arg"])).toEqual({ error: expectedError });
		});

		test(`allows explicit launch of prompt starting with \`${word}\``, () => {
			expect(resolveCliArgv(["launch", word, "prompt text"])).toEqual({
				argv: ["launch", word, "prompt text"],
			});
		});
	}
});

describe("skill command rejection of removed actions", () => {
	test("rejects removed action with CliUsageError", async () => {
		await expect(
			runSkillCommand({
				action: "install" as unknown as SkillAction,
				args: ["@scope/pkg"],
				cwd: process.cwd(),
				flags: {},
			}),
		).rejects.toBeInstanceOf(CliUsageError);
	});

	test("skill list --json discovers local skills from fixture directory", async () => {
		const tempDir = await fs.mkdtemp(path.join(os.tmpdir(), "reverse-skill-list-"));
		try {
			const skillDir = path.join(tempDir, ".reverse", "skills", "fixture-tool");
			await fs.mkdir(skillDir, { recursive: true });
			await Bun.write(
				path.join(skillDir, "SKILL.md"),
				"---\nname: fixture-tool\ndescription: Local fixture skill\n---\n# Fixture\n",
			);
			const stdoutChunks: string[] = [];
			const origWrite = process.stdout.write;
			process.stdout.write = ((chunk: string | Uint8Array) => {
				stdoutChunks.push(String(chunk));
				return true;
			}) as typeof process.stdout.write;
			try {
				const code = await runSkillCommand({
					action: "list",
					args: [],
					cwd: tempDir,
					flags: { json: true },
				});
				expect(code).toBe(0);
				const output = JSON.parse(stdoutChunks.join("")) as { skills: Array<{ name: string }> };
				expect(output.skills.some(s => s.name === "fixture-tool")).toBe(true);
			} finally {
				process.stdout.write = origWrite;
			}
		} finally {
			await fs.rm(tempDir, { recursive: true, force: true });
		}
	});
});
