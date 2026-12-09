import { classifyModel } from "@reverse/catalog/identity";
import type { Model } from "@reverse/ai";

const COMPACT_FAMILIES: Record<string, true> = {
	flash: true,
	mini: true,
	nano: true,
	lite: true,
	haiku: true,
	small: true,
	fast: true,
	spark: true,
	"codex-spark": true,
	air: true,
	tiny: true,
};

const COMPACT_ID_TOKEN_RE = /(?:^|[-_./])(?:flash|mini|nano|lite|haiku|small|fast|tiny)(?:$|[-_./\d])/i;

/**
 * Whether `model` is a compact/fast tier (e.g. deepseek-flash, gemini-flash, gpt-mini, haiku)
 * that benefits from restrained delegation, a concise reverse-engineering prompt, and grouped
 * tool catalogs rather than a 50+ flat command wall.
 */
export function isCompactModel(model: Pick<Model, "id" | "provider" | "identity"> | string | undefined): boolean {
	if (!model) return false;
	if (typeof model === "string") {
		const trimmed = model.trim();
		if (!trimmed) return false;
		const identity = classifyModel("", trimmed, { lenient: true });
		if (identity.family && Object.hasOwn(COMPACT_FAMILIES, identity.family.toLowerCase())) return true;
		return COMPACT_ID_TOKEN_RE.test(trimmed);
	}
	const family = model.identity?.family ?? classifyModel(model.provider ?? "", model.id, { lenient: true }).family;
	if (family && Object.hasOwn(COMPACT_FAMILIES, family.toLowerCase())) return true;
	return COMPACT_ID_TOKEN_RE.test(model.id);
}
