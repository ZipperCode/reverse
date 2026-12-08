import { expect, it } from "bun:test";
import { ThinkingLevel } from "@reverse/agent";
import { Effort } from "@reverse/ai";
import { parseArgs } from "@reverse/coding-agent/cli/args";
import { AUTO_THINKING } from "@reverse/coding-agent/thinking/levels";

it("keeps the model, reasoning selector and prompt separate from --hide-thinking", () => {
	expect(parseArgs(["--hide-thinking", "prompt", "--model", "opus", "--thinking", "xhigh"])).toMatchObject({
		hideThinking: true,
		thinking: Effort.XHigh,
		model: "opus",
		messages: ["prompt"],
	});
});

it.each([
	[["--thinking", "off"], ThinkingLevel.Off],
	[["--thinking=off"], ThinkingLevel.Off],
	[["--thinking", "auto"], AUTO_THINKING],
	[["--thinking", "max"], ThinkingLevel.Max],
])("accepts %j as a reasoning selector", (argv, thinking) => expect(parseArgs(argv).thinking).toBe(thinking));

it.each(["bogus", "inherit"])("reports %s as a CLI usage error", value => {
	const { thinking, invalidFlagValues } = parseArgs(["--thinking", value]);
	expect(thinking).toBeUndefined();
	expect(invalidFlagValues).toEqual([expect.stringContaining(`Invalid --thinking value: "${value}"`)]);
});
