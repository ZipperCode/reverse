import { describe, expect, it } from "bun:test";
import { analyzeTable, cellStatus, parseCell } from "@reverse/tui/charts/table-data";

describe("day-first dates and non-ASCII units", () => {
	it.each([
		"9 Oct",
		"9 paź",
		"3–4 paź",
		"31 paź – 1 lis",
		"5 lis (zmiana), potem 14–15 lis",
		"9. Okt.",
		"9 października 2026",
	])("reads %s as a date", text => {
		expect(parseCell(text).kind).toBe("date");
	});

	it.each([
		["3 decks", { value: 3, fit: "note" }],
		["3 may fail", { value: 3, fit: "prose" }],
		["3–4 zł", { value: 3, upper: 4, fit: "range", figure: "3–4 zł" }],
		["12 żółwi", { value: 12, fit: "note" }],
		["402.7 → 13.3 µs", { value: 402.7e-6, to: 13.3e-6, dim: "duration", unit: "µs", fit: "arrow" }],
	] as const)("reads %s as a number", (text, expected) => {
		expect(parseCell(text)).toMatchObject(expected);
	});

	it("reads `ok.` before a number as Polish 'about', not a status", () => {
		expect(cellStatus("ok. 5–6 gru")).toBeUndefined();
		expect(cellStatus("ok")).toBe("good");
	});

	it("gives a table of day-first dates temporal columns and no measure to plot", () => {
		const analysis = analyzeTable(
			["Osoba", "Termin 1", "Termin 2", "Następny termin"],
			[
				["A", "3–4 paź", "9 paź", "7–8 lis"],
				["B", "10–11 paź", "16 paź", "5 lis (zmiana), potem 14–15 lis"],
				["C", "17–18 paź", "23 paź", "21–22 lis"],
				["D", "24–25 paź", "30 paź", "28–29 lis"],
				["E", "31 paź – 1 lis", "6 lis", "ok. 5–6 gru"],
			],
		);
		expect(analysis.columns.map(column => column.role)).toEqual(["label", "temporal", "temporal", "temporal"]);
		expect(analysis.measures).toEqual([]);
	});
});

describe("infinite chart values", () => {
	it.each(["1e400", "-1e400", "1e308 k", "1e400 → 1", "1–1e400", "1e400/2", "1e400 ms / 2 ms", "1e400 + 1"])(
		"rejects %s as text instead of an infinite number",
		text => {
			expect(parseCell(text).kind).toBe("text");
		},
	);

	it("keeps infinite cells out of table measures", () => {
		const analysis = analyzeTable(
			["Case", "Value"],
			[
				["a", "10"],
				["b", "1e400"],
				["c", "20"],
			],
		);
		expect(analysis.measures[0]!.cells[1]!.kind).toBe("text");
	});
});
