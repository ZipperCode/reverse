import { afterEach, describe, expect, it, vi } from "bun:test";
import { GreenCommand } from "@reverse/coding-agent/extensibility/custom-commands/bundled/ci-green";
import type { CustomCommandAPI } from "@reverse/coding-agent/extensibility/custom-commands/types";
import type { HookCommandContext } from "@reverse/coding-agent/extensibility/hooks/types";
import type { VcsGitRepo } from "@reverse/natives";
import * as vcs from "@reverse/natives/vcs";

afterEach(() => {
	vi.restoreAllMocks();
});

describe("GreenCommand", () => {
	it("includes tag instructions when HEAD has a tag", async () => {
		vi.spyOn(vcs, "requireGit").mockReturnValue({ tagsAt: async () => ["v0.1.0-alpha2"] } as unknown as VcsGitRepo);
		const command = new GreenCommand({ cwd: "/tmp/test" } as unknown as CustomCommandAPI);
		expect(await command.execute([], {} as HookCommandContext)).toContain("v0.1.0-alpha2");
	});
});
