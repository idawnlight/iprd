# cf-config-proxy

Example Cloudflare Worker that proxies Apple's public Private Relay configuration endpoint (`https://mask-api.icloud.com/v6_2/fetchConfigFile`) using [Explicit Placement Hints](https://developers.cloudflare.com/workers/configuration/placement/) so `iprd` can fetch regional configurations (`US-EST`, `DE-CET`, `FI-EET`, etc.) without maintaining an upstream proxy server.

No account credentials are handled by this Worker: `iprd` omits `X-Mask-Subscription-Token` for custom `--config-url` endpoints and still verifies Apple's certificate chain and ECDSA signature locally.

## Routes

- `GET /config` — Proxies Apple's signed `fetchConfigFile` protobuf response.
- `GET /probe` — Returns JSON diagnostics showing `placementRegion`, `cf-placement` POP, egress IP/GeoIP, Apple `via` POP, and the returned Private Relay region and hop `keyID` prefixes.

## Deployment

Cloudflare Workers binds `[placement]` statically per Worker deployment. `wrangler.toml` defines multiple `[env.<region>]` targets sharing the same `src/index.ts`:

```sh
npx wrangler login

# Deploy a specific region (e.g. aws:us-east-1 or aws:eu-central-1)
npx wrangler deploy --env us-east
npx wrangler deploy --env eu-central
```

Verify placement and the returned Apple region:

```sh
curl -sS https://iprd-config-proxy-eu-central.<your-subdomain>.workers.dev/probe
./bin/iprd debug --list --config-url https://iprd-config-proxy-eu-central.<your-subdomain>.workers.dev/config
```

Run `iprd serve` against a deployed Worker:

```sh
./bin/iprd serve --config-url https://iprd-config-proxy-eu-central.<your-subdomain>.workers.dev/config
```

If you want a single entrypoint URL (for example `https://config.example.com/config?region=eu-central`), place an unplaced edge router Worker in front of the regional Workers and forward requests via Service Bindings using default `.fetch()` calls (Placement only applies to `fetch` handlers, not RPC methods).
