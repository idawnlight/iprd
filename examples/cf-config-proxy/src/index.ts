const APPLE_CONFIG_URL = "https://mask-api.icloud.com/v6_2/fetchConfigFile";
const DEFAULT_CLIENT_INFO = "<MacBookPro18,3> <macOS;27.2;26B123>";

interface Env {
	PLACEMENT_REGION?: string;
}

interface ProtoField {
	number: number;
	wire: number;
	uint?: number;
	data?: Uint8Array;
}

function readVarint(buf: Uint8Array, offset: number): [number, number] {
	let value = 0;
	let shift = 0;
	let i = offset;
	while (i < buf.length) {
		const b = buf[i++];
		value += (b & 0x7f) * 2 ** shift;
		if ((b & 0x80) === 0) return [value, i];
		shift += 7;
	}
	throw new Error("truncated varint");
}

function parseProto(buf: Uint8Array): ProtoField[] {
	const fields: ProtoField[] = [];
	let i = 0;
	while (i < buf.length) {
		const [tag, next] = readVarint(buf, i);
		i = next;
		const number = Math.floor(tag / 8);
		const wire = tag & 7;
		if (wire === 0) {
			const [uint, after] = readVarint(buf, i);
			i = after;
			fields.push({ number, wire, uint });
		} else if (wire === 2) {
			const [len, after] = readVarint(buf, i);
			i = after;
			fields.push({ number, wire, data: buf.subarray(i, i + len) });
			i += len;
		} else if (wire === 1) {
			fields.push({ number, wire, data: buf.subarray(i, i + 8) });
			i += 8;
		} else if (wire === 5) {
			fields.push({ number, wire, data: buf.subarray(i, i + 4) });
			i += 4;
		} else {
			throw new Error(`unsupported wire type ${wire}`);
		}
	}
	return fields;
}

function lastBytes(fields: ProtoField[], num: number): Uint8Array | undefined {
	for (let i = fields.length - 1; i >= 0; i--) {
		if (fields[i].number === num && fields[i].wire === 2) return fields[i].data;
	}
	return undefined;
}

function decodeText(bytes?: Uint8Array): string {
	return bytes ? new TextDecoder().decode(bytes) : "";
}

async function sha256Hex(bytes: Uint8Array): Promise<string> {
	const digest = await crypto.subtle.digest("SHA-256", bytes);
	return [...new Uint8Array(digest)]
		.map((b) => b.toString(16).padStart(2, "0"))
		.join("");
}

async function summarizeConfig(raw: Uint8Array) {
	const envelope = parseProto(raw);
	const cfgBytes = lastBytes(envelope, 1);
	if (!cfgBytes) return { error: "missing configuration envelope" };
	const cfg = parseProto(cfgBytes);
	const region = decodeText(lastBytes(cfg, 12));
	const proxies: Record<string, { url: string; keyIDPrefix: string }> = {};
	for (const f of cfg) {
		if (f.number !== 7 || f.wire !== 2 || !f.data) continue;
		const pf = parseProto(f.data);
		const name = decodeText(lastBytes(pf, 6));
		if (name === "Apple" || name === "CloudFlare" || name === "Fastly" || name === "Akamai") {
			const url = decodeText(lastBytes(pf, 2));
			const tokenKey = lastBytes(pf, 4);
			const keyIDPrefix = tokenKey ? (await sha256Hex(tokenKey)).slice(0, 16) : "";
			proxies[name] = { url, keyIDPrefix };
		}
	}
	return { region, proxies };
}

function buildAppleHeaders(incoming: Headers): Headers {
	const headers = new Headers();
	headers.set("X-Mask-Client-Info", incoming.get("X-Mask-Client-Info") || DEFAULT_CLIENT_INFO);
	headers.set("X-Mask-User-Tier", incoming.get("X-Mask-User-Tier") || "SUBSCRIBER");
	headers.set("Retry-Attempt", incoming.get("Retry-Attempt") || "0");
	return headers;
}

async function fetchJSONSafe(url: string): Promise<unknown> {
	try {
		const res = await fetch(url, {
			headers: { "User-Agent": "iprd-config-proxy/0.1" },
		});
		const text = await res.text();
		try {
			return { status: res.status, data: JSON.parse(text) };
		} catch {
			return { status: res.status, text: text.trim().slice(0, 400) };
		}
	} catch (err) {
		return { error: String(err) };
	}
}

export default {
	async fetch(request: Request, env: Env): Promise<Response> {
		if (request.method !== "GET" && request.method !== "HEAD") {
			return new Response("Method Not Allowed\n", { status: 405, headers: { Allow: "GET, HEAD" } });
		}

		const url = new URL(request.url);
		const cf = (request as Request & { cf?: Record<string, unknown> }).cf;

		if (url.pathname === "/probe") {
			const appleRes = await fetch(APPLE_CONFIG_URL, {
				method: "GET",
				headers: buildAppleHeaders(request.headers),
			});
			const raw = new Uint8Array(await appleRes.arrayBuffer());
			const [ipinfo, ipapi, trace, summary] = await Promise.all([
				fetchJSONSafe("https://ipinfo.io/json"),
				fetchJSONSafe("https://api.ipify.org/?format=json"),
				fetchJSONSafe("https://1.1.1.1/cdn-cgi/trace"),
				appleRes.ok ? summarizeConfig(raw) : Promise.resolve({ error: `HTTP ${appleRes.status}` }),
			]);
			return Response.json(
				{
					placementRegion: env.PLACEMENT_REGION ?? null,
					requestCfColo: cf?.colo ?? null,
					requestCfCountry: cf?.country ?? null,
					apple: {
						status: appleRes.status,
						bytes: raw.byteLength,
						via: appleRes.headers.get("via"),
						etag: appleRes.headers.get("etag"),
						epoch: appleRes.headers.get("proxy-config-epoch"),
						...summary,
					},
					egress: {
						ipify: ipapi,
						ipinfo,
						cfTrace: trace,
					},
				},
				{ headers: { "Cache-Control": "no-store" } },
			);
		}

		if (url.pathname === "/config") {
			const appleRes = await fetch(APPLE_CONFIG_URL, {
				method: "GET",
				headers: buildAppleHeaders(request.headers),
			});
			const outHeaders = new Headers();
			outHeaders.set("Content-Type", "application/octet-stream");
			for (const name of ["proxy-config-epoch", "etag", "generation-count", "cache-control", "expires"]) {
				const value = appleRes.headers.get(name);
				if (value) outHeaders.set(name, value);
			}
			const via = appleRes.headers.get("via");
			if (via) outHeaders.set("X-Apple-Via", via);
			if (env.PLACEMENT_REGION) outHeaders.set("X-Placement-Region", env.PLACEMENT_REGION);
			if (cf?.colo) outHeaders.set("X-Request-Colo", String(cf.colo));
			return new Response(request.method === "HEAD" ? null : appleRes.body, {
				status: appleRes.status,
				headers: outHeaders,
			});
		}

		return new Response("Not Found\nUse /config or /probe\n", { status: 404 });
	},
};
