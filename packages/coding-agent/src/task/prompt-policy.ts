import type { Model } from "@reverse/ai";
import { type DelegationBias, resolveDelegationBias } from "@reverse/catalog/compat/delegation";
import type { ToolSession } from "..";
import { isCompactModel } from "../utils/compact-model";

/**
 * Effective delegation bias for `model`: catalog-authored overrides win; compact/fast
 * models without an explicit bias default to `restrained` to avoid noisy subagent fan-out.
 */
export function resolveEffectiveDelegationBias(model: Model): DelegationBias {
	const bias = resolveDelegationBias(model);
	if (bias === "balanced" && isCompactModel(model)) return "restrained";
	return bias;
}

/**
 * Delegation bias of the session's active model, for tool descriptions that
 * nudge toward subagents; `balanced` before a model is bound.
 */
export function sessionDelegationBias(session: ToolSession): DelegationBias {
	const model = session.getActiveModel?.();
	return model ? resolveEffectiveDelegationBias(model) : "balanced";
}
