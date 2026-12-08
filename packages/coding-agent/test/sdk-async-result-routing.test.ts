import { describe, it } from "bun:test";
import * as path from "node:path";
import { TempDir } from "@reverse/utils";

const probe = path.join(import.meta.dir, "fixtures/sdk-async-routing-probe.ts");

describe("SDK subagent IRC follow-up delivery", () => {
	it.each([
		["single", "a single root"],
		["collision", "two live roots with default agent ids"],
		["reload", "an unrelated root reopened from disk"],
		["unique", "two roots with distinct agent ids"],
	])(
		"persists the follow-up only in its owning session (%s: %s)",
		mode => {
			using home = TempDir.createSync("@reverse-async-routing-");
			const result = Bun.spawnSync([process.execPath, probe, mode], {
				env: { ...process.env, HOME: home.path(), REVERSE_PROFILE: "reverse-desktop-test" },
				stderr: "pipe",
				timeout: 45_000,
			});
			if (result.exitCode !== 0) {
				throw new Error(`IRC follow-up ${mode} failed (${result.exitCode}):\n${result.stdout}\n${result.stderr}`);
			}
		},
		60_000,
	);
});
