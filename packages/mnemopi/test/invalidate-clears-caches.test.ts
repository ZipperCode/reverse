import { expect, spyOn, test } from "bun:test";
import { initBeam } from "@reverse/mnemopi/core/beam/schema";
import { invalidate, remember } from "@reverse/mnemopi/core/beam/store";
import type { RecallResult } from "@reverse/mnemopi/core/beam/types";
import { QueryCache } from "@reverse/mnemopi/core/query-cache";
import { openDatabase } from "@reverse/mnemopi/db";
import { beamState, closing } from "./helpers/Umnemopi2";

test.each(["working", "episodic", "missing"] as const)(
	"invalidating a %s row clears cached recall only on a match",
	kind => {
		using db = closing(openDatabase(":memory:"));
		using cache = closing(new QueryCache<RecallResult>());
		initBeam(db);
		const beam = beamState(db, "session-a");
		beam.caches.queryCache = cache;
		const working = remember(beam, "quarterly corridor forecast");
		db.run(
			"INSERT INTO episodic_memory (id, content, source, timestamp, session_id) VALUES ('episode', 'forecast summary', 'test', datetime('now'), ?)",
			[beam.sessionId],
		);
		const clear = spyOn(cache, "invalidate");
		const matched = kind !== "missing";
		expect(invalidate(beam, kind === "working" ? working : kind === "episodic" ? "episode" : "missing")).toBe(
			matched,
		);
		expect(clear).toHaveBeenCalledTimes(matched ? 1 : 0);
	},
);
