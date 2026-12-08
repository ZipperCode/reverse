import { expect, it } from "bun:test";
import { dropSettingsGroupShadows } from "@reverse/coding-agent/config/settings";

it("drops scalar group shadows without removing valid siblings or unrelated keys", () => {
	const kept = {
		tui: { mouse: true },
		autoResume: true,
		cycleOrder: ["a", "b"],
		permissions: { allow: ["Bash"] },
		$schema: "https://example.com/settings.schema.json",
	};
	const file = "/proj/.reverse/settings.json";
	expect(dropSettingsGroupShadows({ ...kept, model: "opus", auth: { broker: "nonsense" } }, file)).toEqual({
		...kept,
		auth: {},
	});
	expect(dropSettingsGroupShadows({ tui: "fullscreen" }, file)).toEqual({});
});
