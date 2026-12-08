import { expect, test } from "bun:test";
import { parseImageMetadata } from "../src/mime";

test("reads dimensions from a complete 25-byte VP8L header without requiring pixel data", () => {
	const header = Buffer.alloc(25);
	header.write("RIFF");
	header.write("WEBPVP8L", 8);
	header[20] = 0x2f;
	header.writeUInt32LE((1 << 28) | (15 << 14) | 31, 21);
	expect(parseImageMetadata(header)).toEqual({
		mimeType: "image/webp",
		width: 32,
		height: 16,
		channels: 4,
		hasAlpha: true,
	});
	expect(parseImageMetadata(header.subarray(0, 24))).toEqual({ mimeType: "image/webp" });
	for (const chunk of ["VP8X", "VP8 "]) {
		header.write(chunk, 12);
		expect(parseImageMetadata(header)).toEqual({ mimeType: "image/webp" });
	}
});
