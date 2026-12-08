import { expect, it } from "bun:test";
import { type } from "@reverse/reversetype/ark";

it.each([undefined, null, true, 5, 99999n, Symbol()])("rejects %p as a property definition", bad => {
	// @ts-expect-error
	expect(() => type({ bad })).toThrow();
});
