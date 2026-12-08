import { afterEach, describe, expect, it } from "bun:test";
import { probeRelayServer, waitForRelayExtension } from "../src/tools/browser/relay/probe";
import { startRelayServer } from "../src/tools/browser/relay/server";
describe("reverse relay isolation & fingerprint verification", () => {
	const serversToClose: Array<{ stop(closeActiveConnections?: boolean): void | Promise<void> }> = [];

	afterEach(async () => {
		for (const s of serversToClose) {
			try {
				await s.stop(true);
			} catch {}
		}
		serversToClose.length = 0;
	});

	it("probeRelayServer returns false for unrelated relay 503 JSON, regular Chrome 200 JSON, bad JSON; true for reverse 503/200 JSON", async () => {
		let mockResponse: { status: number; body: string } = { status: 503, body: "{}" };

		const mockServer = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			fetch(req) {
				const url = new URL(req.url);
				if (url.pathname === "/json/version") {
					return new Response(mockResponse.body, {
						status: mockResponse.status,
						headers: { "content-type": "application/json" },
					});
				}
				return new Response("Not found", { status: 404 });
			},
		});
		serversToClose.push(mockServer);
		const cdpUrl = `http://127.0.0.1:${mockServer.port}`;

		// 1. Unrelated or upstream omp relay 503 JSON (no reverseRelayVersion)
		for (const foreignBody of [
			{
				error: "Extension not connected",
				extensionSeen: false,
				uptimeMs: 1000,
				otherRelayVersion: "18.11.2",
				otherRelayCdpClients: 0,
			},
			{
				error: "relay extension is not connected",
				ompRelayVersion: "19.4.0",
				ompRelayInstance: crypto.randomUUID(),
				ompRelayCdpClients: 0,
			},
		]) {
			mockResponse = {
				status: 503,
				body: JSON.stringify(foreignBody),
			};
			expect(await probeRelayServer(cdpUrl)).toBeFalse();
		}

		// 2. Regular Chrome 200 JSON (standard CDP fields only, no reverseRelayVersion)
		mockResponse = {
			status: 200,
			body: JSON.stringify({
				Browser: "Chrome/136.0.0.0",
				"Protocol-Version": "1.3",
				"User-Agent": "Mozilla/5.0",
				"V8-Version": "13.6.0",
				webSocketDebuggerUrl: `ws://127.0.0.1:${mockServer.port}/devtools/browser/abc`,
			}),
		};
		expect(await probeRelayServer(cdpUrl)).toBeFalse();

		// 3. Bad JSON
		mockResponse = {
			status: 503,
			body: "<html><body>503 Service Unavailable</body></html>",
		};
		expect(await probeRelayServer(cdpUrl)).toBeFalse();

		// 4. New reverse 503 JSON (waiting for extension, has reverseRelayVersion)
		mockResponse = {
			status: 503,
			body: JSON.stringify({
				error: "Extension not connected",
				extensionSeen: false,
				uptimeMs: 1000,
				reverseRelayVersion: "18.11.2",
				reverseRelayCdpClients: 0,
			}),
		};
		expect(await probeRelayServer(cdpUrl)).toBeTrue();

		// 5. New reverse 200 JSON (extension connected, has reverseRelayVersion)
		mockResponse = {
			status: 200,
			body: JSON.stringify({
				Browser: "Chrome/136.0.0.0",
				reverseRelayVersion: "18.11.2",
				reverseRelayCdpClients: 1,
				webSocketDebuggerUrl: `ws://127.0.0.1:${mockServer.port}/cdp`,
			}),
		};
		expect(await probeRelayServer(cdpUrl)).toBeTrue();
	});

	it("verifies real reverse relay reports 503 when no extension connected, and unrelated relay response is rejected", async () => {
		// Start a real reverse relay on a dynamic port
		const realRelay = startRelayServer({ port: 0 });
		serversToClose.push(realRelay);

		const relayUrl = `http://127.0.0.1:${realRelay.port}`;

		// Verify that without extension, real relay responds with 503 and reverseRelayVersion
		const resp = await fetch(`${relayUrl}/json/version`);
		expect(resp.status).toBe(503);
		const body = (await resp.json()) as Record<string, unknown>;
		expect(body.reverseRelayVersion).toBeDefined();
		expect(body.otherRelayVersion).toBeUndefined();

		// probeRelayServer against real reverse relay must return true
		expect(await probeRelayServer(relayUrl)).toBeTrue();

		// Occupied foreign / upstream omp relay refusal:
		// When a port is occupied by an upstream omp or unrelated relay, probeRelayServer rejects it
		// and waitForRelayExtension refuses to treat it as ready.
		const occupiedOtherServer = Bun.serve({
			hostname: "127.0.0.1",
			port: 0,
			fetch(req) {
				const url = new URL(req.url);
				if (url.pathname === "/json/version") {
					return new Response(
						JSON.stringify({
							error: "Extension not connected",
							ompRelayVersion: "19.4.0",
							ompRelayInstance: crypto.randomUUID(),
							ompRelayCdpClients: 0,
						}),
						{
							status: 200,
							headers: { "content-type": "application/json" },
						},
					);
				}
				return new Response("Not found", { status: 404 });
			},
		});
		serversToClose.push(occupiedOtherServer);
		const occupiedUrl = `http://127.0.0.1:${occupiedOtherServer.port}`;
		expect(await probeRelayServer(occupiedUrl)).toBeFalse();
		expect(await waitForRelayExtension(occupiedUrl)).toBe("outdated-relay");
	});

	it("probes default relay port without colliding with ambient services", async () => {
		const DEFAULT_RELAY_URL = "http://127.0.0.1:9234";
		// Probe default relay port: should either return true (if a reverse relay is already running)
		// or false (if inactive, foreign service, or unrelated relay relay), without throwing.
		const result = await probeRelayServer(DEFAULT_RELAY_URL);
		expect(typeof result).toBe("boolean");
	});
});
