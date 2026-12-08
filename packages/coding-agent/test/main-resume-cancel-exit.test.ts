import { expect, it, vi } from "bun:test";
import { TempDir } from "@reverse/utils";
import { resumeThroughCli, writeSessionFile } from "./helpers/Ucodingagen27";

it("exits cleanly when the startup --resume picker is cancelled instead of hanging", async () => {
	using temp = TempDir.createSync("@reverse-resume-cancel-");
	await writeSessionFile(temp, "existing-session");
	const selectSession = vi.fn(async () => null);
	const { exitCodes } = await resumeThroughCli(temp, undefined, selectSession);
	expect(selectSession).toHaveBeenCalledTimes(1);
	expect(exitCodes).toEqual([0]);
}, 15_000);
