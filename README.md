# iprd

`iprd` is a standalone iCloud Private Relay client and local proxy daemon written in Go.

On macOS and iOS, Private Relay is tied to system daemons and restricted to Safari and specific Apple traffic. `iprd` implements the protocol stack directly in pure Go (`CGO_ENABLED=0`), turning an iCloud+ subscription into a standard local proxy on any platform Go supports. It listens on a single port for SOCKS5 (`CONNECT` and `UDP ASSOCIATE`), HTTP `CONNECT`, and plain HTTP requests, forwarding traffic over two-hop QUIC/HTTP/3 (with automatic HTTP/2 TCP fallback).

## Usage

Requires Go 1.26+ and an Apple Account with iCloud+.

```sh
go build -o bin/iprd ./cmd/iprd
```

Authenticate once to provision an Anisette v3 identity (`runtime/anisette/`) and save MobileMe credentials (`runtime/account.json`):

```sh
./bin/iprd auth
```

Start the proxy (defaults to `0.0.0.0:1080`):

```sh
./bin/iprd serve --listen 127.0.0.1:1080
```

In another terminal:

```sh
curl --socks5-hostname 127.0.0.1:1080 https://api.ipify.org/
curl --proxy http://127.0.0.1:1080 https://api.ipify.org/
curl --proxy http://127.0.0.1:1080 http://example.com/
```

`serve` refreshes the CSF subscription, verifies Apple's signed relay configuration, and maintains an in-memory pool of blind-signed tokens for each hop. Active configurations and proxy tokens stay in memory and are never written to disk.

## Route Selection and Debugging

List all relays and two-hop paths from Apple's public configuration (no account needed):

```sh
./bin/iprd debug --list
```

Prefer specific ingress or egress vendors/hostnames, or force `h3` / `h2` transport (defaults to `auto`, which prefers H3 and falls back to H2 for TCP):

```sh
./bin/iprd serve --egress Fastly,CloudFlare
./bin/iprd serve --transport h2 --ingress Apple --egress cp4.cloudflare.com
```

Run a one-shot probe through both hops without starting the proxy listener:

```sh
# TCP probe (defaults to H3 with H2 fallback; use --transport h2 or h3 to pin)
./bin/iprd debug --url https://api.ipify.org/
./bin/iprd debug --transport h2 --url https://api.ipify.org/

# UDP DNS probe over two-hop QUIC / HTTP/3
./bin/iprd debug --udp 1.1.1.1:53 --egress Fastly

# JSON output
./bin/iprd debug --json
```

## Flags

```text
iprd auth  [--anisette-state DIR] [--anisette-server URL] [--output FILE] [--init-only] [--debug-dir DIR]
iprd csf   [--account FILE] [--output FILE]
iprd serve [--listen ADDR] [--account FILE | --subscription FILE] [--anisette-state DIR]
           [--anisette-server URL] [--token-pool-size N] [--transport auto|h3|h2]
           [--config-file FILE | --config-url URL | --config-proxy URL]
           [--geohash auto|GEOHASH] [--ingress PREF] [--egress PREF]
iprd debug [--list] [--json] [--url URL | --udp HOST:PORT] [--timeout DURATION]
           [--transport auto|h3|h2] [--config-file FILE | --config-url URL | --config-proxy URL]
           [--geohash auto|GEOHASH] [--account FILE | --subscription FILE]
           [--ingress PREF] [--egress PREF]
```

By default, credentials are read from `runtime/account.json`, Anisette state from `runtime/anisette`, and Anisette headers from `https://new.ani.sidestore.io`. `--token-pool-size` defaults to 60 tokens per hop (refilling at 30).

Apple's GrandSlam login (`iprd auth`) [currently rejects](https://github.com/SideStore/SideStore/issues/1709) Android-based `CoreADI` providers (`-80045`), whereas `https://new.ani.sidestore.io` succeeds. Once `runtime/account.json` is created, however, Private Relay token issuance (`iprd serve` and `iprd debug`) works with standard self-hosted Android `CoreADI` v3 servers (e.g., [`anisette-v3-server`](https://github.com/Dadoum/anisette-v3-server)). To avoid load on public Anisette instances during normal operation, run `auth` once against the default server, then point `serve` at a local v3 server with its own state directory (via flags or `IPRD_ANISETTE_SERVER` / `IPRD_ANISETTE_STATE`):

```sh
./bin/iprd serve --anisette-server http://127.0.0.1:6969 --anisette-state runtime/anisette-local
```

The published Docker image (`ghcr.io/idawnlight/iprd`) bundles `anisette-v3-server` and sets `IPRD_ANISETTE_SERVER=http://127.0.0.1:6969` automatically, so `auth` uses `https://new.ani.sidestore.io` while `serve` and `debug` issue tokens against the in-container v3 server:

```sh
docker run --rm -it -v ./runtime:/app/runtime ghcr.io/idawnlight/iprd auth
docker run -d --name iprd -p 1080:1080 -v ./runtime:/app/runtime ghcr.io/idawnlight/iprd
```

## Location and Geohash

Exit IP location in Private Relay is controlled at two separate layers: the country and time zone are determined by the token key in the signed configuration, and the city within that region is selected per stream by the `Sec-CH-Geohash` header.

### Country and Time Zone Selection (`fetchConfigFile` and `tokenKeyInfo`)

The public configuration endpoint (`https://mask-api.icloud.com/v6_2/fetchConfigFile`) requires no account credentials—only the `X-Mask-Client-Info` header—and returns a configuration scoped to the requester's country and time zone (for example, `JP-JST`, `FI-EET`, `US-EST`, or `US-PST`).

Each regional configuration assigns a region-specific RSA blind-signature public key (`tokenKeyInfo`) to every hop, even when the proxy hostname and TLS raw public keys are shared globally (such as `mask.icloud.com:443` and `cp4.cloudflare.com:443`). When the egress hop redeems a `PrivacyToken`, it determines the client's country and time zone from the token's 32-byte `keyID` (`SHA-256(tokenKeyInfo)`), not from which Apple ingress POP forwarded the connection.

Apple's token issuer (`/prod/v1/fetchAuthTokens`) does not check whether the client's source IP matches the region of the requested `tokenKeyInfo`. You can fetch `fetchConfigFile` through a custom HTTP(S) endpoint with `--config-url` (or `IPRD_CONFIG_URL`, see [`examples/cf-config-proxy`](examples/cf-config-proxy) for a Cloudflare Workers Placement example), route Apple's endpoint through an upstream proxy with `--config-proxy` (`http://`, `https://`, `socks5://`, or `socks5h://`), or load a saved configuration file with `--config-file` (which disables periodic configuration refresh), while keeping token issuance and relay traffic direct. Custom `--config-url` endpoints still undergo full Apple ECDSA signature verification and never receive `X-Mask-Subscription-Token`:

```sh
# Fetch the regional configuration from a custom HTTP(S) endpoint
./bin/iprd serve --config-url https://your-config-proxy.example/config --geohash dr4s

# Fetch the regional configuration through an upstream proxy
./bin/iprd serve --config-proxy socks5://127.0.0.1:1081 --geohash ud9w

# Or download the configuration manually on a machine in the target region and load it locally
curl -s -H 'X-Mask-Client-Info: <macOS;26.2;25C56> <NetworkServiceProxy/1.0 (com.apple.networkserviceproxy/990.40.2)>' \
  https://mask-api.icloud.com/v6_2/fetchConfigFile -o config.pb
./bin/iprd serve --config-file config.pb --geohash ud9w
```

For example, a client in Japan using a `FI-EET` or `US-EST` configuration issues valid tokens for that region and receives Finnish (`loc=FI`) or US Eastern (`loc=US`) exit IPs across Cloudflare, Fastly, and Akamai—even while dialing through its local Japanese Apple ingress and local Tokyo Cloudflare POP (`colo=NRT`).

### City Selection (`Client-Geohash` and `Sec-CH-Geohash`)

When the Apple ingress hop responds `200 OK` to `CONNECT` or `CONNECT-UDP`, it returns `Client-Geohash: "xxxx"`, an RFC 8941 structured string containing a 4-character base32 geohash (~39 km × 19.5 km) derived from the client's source IP.

On the second hop, `--geohash` controls the `Sec-CH-Geohash: "xxxx"` request header on each egress `CONNECT` or `CONNECT-UDP` stream to steer the exit IP to a city subnet within the token's country and time zone from Apple's [egress geofeed](https://mask-api.icloud.com/egress-ip-ranges.csv) without consuming additional tokens:

| `--geohash` | Egress Header | Cloudflare | Fastly | Akamai |
| --- | --- | --- | --- | --- |
| *(omitted)* (default) | *(not sent)* | Default regional `/45` | Region/country `/40` or `/48` | Default POP `:4000::/64` |
| `auto` or `<4-char>` (e.g. `dr4s`) | `Sec-CH-Geohash: "xxxx"` | Matching city `/45` | Matching city `/52` | Matching city `:6xxx::/64` / `:axxx::/64` / `:exxx::/64` |
| Outside token's country / time zone | `Sec-CH-Geohash: "xxxx"` | Clamped to nearest border city in the token's region | Falls back to default region prefix | Falls back to default `:4000::/64` |

## Internals

- `internal/auth` — Anisette v3 provisioning, GrandSlam SRP-6a (`s2k` / `s2k_fo`), 2FA, MobileMe login, and CSF token exchange.
- `internal/control` — Protobuf configuration parser, Apple `networkserviceproxy` certificate chain and ECDSA signature verification, `RSABSSA-SHA384-PSS-Deterministic` token blinding, and token pool management.
- `internal/relay` — Single-hop QUIC/HTTP/3 (TCP and UDP) and HTTP/2 (TCP) clients composed recursively (egress dials through ingress).
- `internal/proxy` — Mixed SOCKS5 and HTTP listener.
- `internal/diagnostic` — Stage reporter for `iprd debug`.

Private Relay servers present bare SPKIs during TLS 1.3 handshakes via RFC 7250 (`server_certificate_type = 2`) instead of X.509 certificates. Since standard `crypto/tls` does not support RFC 7250, `go.mod` points to [`github.com/idawnlight/quic-go`](https://github.com/idawnlight/quic-go/tree/iprd-rpk), which adds raw public key support for both TLS 1.3 and QUIC.

```sh
go vet ./...
go test -race ./...
```

## Not Implemented Yet

- OHTTP and ODoH: `*_OHTTP`, `*_OHTTP_Relay`, and `Apple_DOH` entries in the signed configuration (and the `odoh` DNS weights table) are shown by `debug --list` but not used. DNS goes through SOCKS5 remote hostname resolution or standard UDP relay (`CONNECT-UDP`).
- Destination-based `preferredPathPatterns` and `fetchPreferredPath`: Egress vendors publish CIDR/domain matching rules and a `fetchPreferredPath` endpoint in the configuration to steer specific destinations to specific egress nodes. `iprd` uses static weight/preference selection across published paths.
- Hardware BAA attestation (`DeviceIdentity`): The configuration (`authType = 3`) accepts either hardware-backed BAA signatures or Anisette. For cross-platform portability, `iprd` only implements the Anisette branch.
