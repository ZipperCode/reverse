import { expect, it } from "bun:test";
import { substitutePluginRoot } from "@reverse/coding-agent/discovery/substitute-plugin-root";

// Concatenation avoids the noTemplateCurlyInString lint rule on the literal placeholders.
const CLAUDE_VAR = "$" + "{CLAUDE_PLUGIN_ROOT}";
const REVERSE_VAR = "$" + "{REVERSE_PLUGIN_ROOT}";

it("substitutePluginRoot replaces both variables recursively through strings, arrays and objects", () => {
	const input = {
		command: `${CLAUDE_VAR}:${REVERSE_VAR}`,
		args: ["--config", `${CLAUDE_VAR}/config.json`],
		env: { HOME: REVERSE_VAR },
	};
	expect(substitutePluginRoot(input, "/p")).toEqual({
		command: "/p:/p",
		args: ["--config", "/p/config.json"],
		env: { HOME: "/p" },
	});
});

it("leaves unrelated plugin variables unexpanded", () => {
	const otherVariable = "$" + "{OTHER_PLUGIN_ROOT}";
	expect(substitutePluginRoot(`${otherVariable}/server`, "/p")).toBe(`${otherVariable}/server`);
});
