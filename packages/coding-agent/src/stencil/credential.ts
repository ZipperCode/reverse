import { STREAM_AUTH_ENV, STREAM_AUTH_PROVIDER } from "@reverse/wire";
import { discoverSessionAuthStorage as discoverAuthStorage } from "../session/auth-broker-config";
import type { AuthStorage } from "../session/auth-storage";

/**
 * Bearer credential presented to Stencil services (`STENCIL_API_KEY` or stencil.so credential).
 */
export class StencilCredential {
	#storage?: AuthStorage;

	async resolve(): Promise<string | null> {
		const fromEnv = process.env[STREAM_AUTH_ENV]?.trim();
		if (fromEnv) return fromEnv;
		this.#storage ??= await discoverAuthStorage();
		const token = await this.#storage.keys.get(STREAM_AUTH_PROVIDER);
		return token?.trim() || null;
	}

	static get missingMessage(): string {
		return `a stencil.so account is required: run reverse and use /login → Stencil, or set ${STREAM_AUTH_ENV}`;
	}

	close(): void {
		this.#storage?.close();
		this.#storage = undefined;
	}
}
