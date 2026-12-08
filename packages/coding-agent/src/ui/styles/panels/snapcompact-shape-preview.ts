/** The snapcompact preview: the muted caption and a notice where the (native-only) sample image would be. */
import { type Block, defineRolePainter } from "@reverse/tui/term/paint";
import { truncate } from "@reverse/tui/text/width";
import type { TspTextProps } from "@reverse/wire";
import { plainText, propsOf, termOf } from "./common";

const NOTICES: Readonly<Record<string, string>> = {
	rendering: "rendering sample…",
	failed: "(sample render failed)",
	ready: "(graphic sample needs a Kitty-graphics terminal)",
};

defineRolePainter("col", "omp.preview.snapcompact-shape", (node, cx): Block => {
	const theme = cx.theme;
	const term = termOf<{ graphics: boolean; state: string }>(node);
	const caption = node.children()[0];
	const text = caption ? plainText(propsOf<TspTextProps>(caption).spans) : "";
	const notice = term.graphics
		? (NOTICES[term.state ?? "rendering"] ?? NOTICES.ready!)
		: "(graphic sample needs a Kitty-graphics terminal)";
	return {
		rows: [
			theme.fg("muted", truncate(`  ${text}`, cx.width, theme.symbols.ellipsis)),
			"",
			theme.fg("dim", truncate(`  ${notice}`, cx.width, theme.symbols.ellipsis)),
		],
	};
});
