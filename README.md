# Conntrack Collector (`conntrack-collector`)

Decoupled NetFlow v5 / NetFlow v9 / IPFIX (v10) collector, ClickHouse storage backend, CLI query tool (`flowctl`), and web explorer (`conntrack-collector-web`). Designed as the companion collector to [`conntrack-netflow`](https://github.com/sogasawara/conntrack-netflow) and [`conntrack-probe`](https://github.com/sogasawara/conntrack-probe) while also ingesting NetFlow v5 and v9 from routers and switches.

## Architecture

- **`conntrack-collector`** (`cmd/collector`) — UDP ingest daemon listening on `:9995`, decoding NetFlow v5, NetFlow v9, and IPFIX (including pre/post-NAT tuples, IPv4/IPv6, SNMP ifIndexes, ASNs, and millisecond timestamps) and batch-inserting into ClickHouse.
- **`conntrack-collector-web`** (`cmd/web`) — Standalone HTTP API and embedded web UI reading from ClickHouse independently so UI updates or restarts never drop UDP flow packets. Requires sign-in (local password, OIDC SSO, or both) and can serve HTTPS itself.
- **`flowctl`** (`cmd/flowctl`) — CLI for querying active hosts, summaries, top talkers/ports, and filtered flows (`table`, `json`, `csv`).
- **ClickHouse** (`internal/store/schema.sql`) — Daily-partitioned `MergeTree` table (`flows`) with IPv6/IPv4-mapped Bloom filter indexes, 365-day TTL, and a 1-minute `SummingMergeTree` pre-aggregation (`flows_1m`) that answers unfiltered statistics alongside `flows` on partial edge minutes so totals remain window-exact. Tables live in the database named by `-ch-db` (default `netflow`).

## Quick Start

### 1. Start ClickHouse

```bash
docker run -d --name clickhouse --restart unless-stopped \
  --ulimit nofile=262144:262144 \
  -p 127.0.0.1:8123:8123 -p 127.0.0.1:9000:9000 \
  -v /data/clickhouse:/var/lib/clickhouse \
  -e CLICKHOUSE_DB=netflow \
  -e CLICKHOUSE_USER=netflow \
  -e CLICKHOUSE_PASSWORD=your-password \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  clickhouse/clickhouse-server:latest
```

The ports are published on loopback only. If the collector or web UI run on another host, publish on a private address instead and firewall it; do not expose ClickHouse to untrusted networks.

### 2. Build

```bash
make test
make build
```

Binaries are written to `bin/`:
- `bin/conntrack-collector`
- `bin/conntrack-collector-web`
- `bin/flowctl`

### 3. Run

```bash
export CLICKHOUSE_PASSWORD=your-password

# Start UDP collector (creates the database and tables on first run)
./bin/conntrack-collector -listen :9995 -hosts 192.168.1.1=router,192.168.1.20=switch

# Start decoupled Web UI on another process/host. It will not start until a
# sign-in method is configured; see "Web UI Sign-In" below.
./bin/conntrack-collector-web -config web.json
```

### 4. Query via `flowctl`

```bash
# List exporters seen in the last 24h
./bin/flowctl hosts --last 24h

# Summary & top talkers/ports
./bin/flowctl stats --host router --last 6h

# Search by IP or CIDR (matches both pre-NAT and post-NAT IPs)
./bin/flowctl query --ip 192.168.1.0/24 --port 443 --last 1h

# NAT-translated flows as JSON
./bin/flowctl query --nat --limit 25 --format json
```

## Web UI Sign-In

The web UI and its API require sign-in. The server **refuses to start** unless a local password or OIDC SSO is configured, or `auth.allow_insecure_no_auth` is explicitly set to `true`. Settings live in a JSON file (default `/etc/conntrack-collector/web.json`, see [`deploy/web.example.json`](deploy/web.example.json)) so secrets never appear on the command line. The `auth` block has the same shape as the conntrack dashboard's and can be copied between the two.

### 1. Generate a Local Password Hash (optional if using OIDC only)

```bash
./bin/conntrack-collector-web -hash-password
```

This prints a PBKDF2-SHA256 hash (`$pbkdf2-sha256$...`) to paste into `auth.password_hash`. Keeping a local password alongside OIDC gives you a way in if the identity provider is unreachable.

### 2. Create the Config File

```bash
sudo cp deploy/web.example.json /etc/conntrack-collector/web.json
sudo chmod 600 /etc/conntrack-collector/web.json
# Edit listen and auth settings
```

A minimal file:

```json
{
  "listen": ":8090",
  "auth": {
    "username": "admin",
    "password_hash": "$pbkdf2-sha256$i=310000$..."
  }
}
```

Unknown keys are rejected at startup, so a misspelled setting fails loudly instead of being silently ignored. `auth.session_ttl` defaults to `24h`. `auth.session_secret` is optional: when omitted, a random secret is generated at each start (so everyone is signed out on restart); if you set one, it must be at least 32 characters. Sign-in attempts are limited to 10 per minute per client address (per /64 for IPv6).

`/api/health` is behind sign-in like every other `/api/*` route. For unauthenticated uptime probes, `GET /healthz` returns plain text `ok` (`200`) when ClickHouse responds to ping or `unavailable` (`503`) otherwise, with no counts or error details.

### 3. HTTPS (recommended)

Without TLS, the password and session cookie cross the network in the clear and the server logs a warning. To have the server terminate TLS itself, combine the certificate chain and private key into one PEM file (leaf first, then intermediates, then the key) and point `tls_cert` (or `-tls-cert`) at it:

```bash
sudo sh -c 'cat fullchain.pem privkey.pem > /etc/conntrack-collector/server.pem'
sudo chmod 600 /etc/conntrack-collector/server.pem
```

The file is checked every `tls_reload_interval` (default `30s`) and on `SIGHUP`; if a partial or invalid file is seen during renewal, the last valid certificate stays in use. Under the shipped systemd unit the certificate is passed as a credential, which is copied at start, so restart the service after renewing.

If you terminate TLS in a reverse proxy instead, the server cannot tell the connection is encrypted and the session cookie is not marked `Secure`.

### 4. SSO (Google, Okta, any OIDC provider)

`auth.oidc` implements the OpenID Connect Authorization Code flow with PKCE, using the provider's discovery document, `id_token` signature verification against the provider's published keys (`jwks_uri`; RS256/384/512, PS256/384/512 and ES256/384/512), `id_token` claim checks (`iss`, `aud`, `azp`, `nonce`, `exp`, `iat`, `nbf`) and the userinfo endpoint.

- **`redirect_url` must be `https://`** for anything but localhost. Register `https://<host>:<port>/auth/oidc/callback` with the provider.
- **The server needs outbound HTTPS** to the provider's discovery, token, key set (`jwks_uri`) and userinfo endpoints.
- **An allowlist is required.** At least one of `allowed_emails`, `allowed_domains` or `allowed_groups` must be set; otherwise any account at the provider could sign in, so the server refuses to start. Email and domain matches require `email_verified`.

```json
"oidc": {
  "enabled": true,
  "provider": "google",
  "client_id": "YOUR_CLIENT_ID.apps.googleusercontent.com",
  "client_secret": "YOUR_CLIENT_SECRET",
  "redirect_url": "https://flows.example.com:8090/auth/oidc/callback",
  "allowed_emails": ["you@example.com"]
}
```

For Okta set `"provider": "okta"` and `"issuer_url": "https://your-org.okta.com/oauth2/default"`; to use `allowed_groups`, add `"groups"` to `"scopes"` and configure a `groups` claim. Any other OIDC provider (Keycloak, Authentik, Entra ID) works with `"provider": "oidc"`, a `"display_name"` and its `"issuer_url"`.

### Web Server Flags

Explicit flags override the config file.

| Flag | Default | Description |
| --- | --- | --- |
| `-config` | `/etc/conntrack-collector/web.json` | JSON config file (optional if the default path does not exist) |
| `-hash-password` | `false` | Read a password from stdin, print its hash, and exit |
| `-listen` | `:8090` | `address:port` to serve on |
| `-tls-cert` | `""` | Combined PEM file (certificate chain + private key) |
| `-tls-reload-interval` | `30s` | How often to check `tls-cert` for changes |
| `-auth-user` | `""` | Override `auth.username` |
| `-ch-addr` | `127.0.0.1:9000` | ClickHouse native address (`CLICKHOUSE_ADDR`) |
| `-ch-db` | `netflow` | ClickHouse database (`CLICKHOUSE_DB`) |
| `-ch-user` | `netflow` | ClickHouse username (`CLICKHOUSE_USER`) |
| `-ch-pass` | `""` | ClickHouse password (`CLICKHOUSE_PASSWORD`) |

## Operational Notes

- **Receive buffer.** `-rcvbuf` (default 8 MiB) is capped by the kernel at `net.core.rmem_max`. The collector checks what it was actually given and logs a warning with the `sysctl` command to run if it is smaller.
- **Exporter clocks.** `flow_end` is the partition key and what every query filters on, so it is not taken on trust. A flow whose end time is more than `-max-flow-age` (default 24h) in the past or `-max-future-skew` (default 5m) ahead of the time it was received is moved to end at the receive time, keeping its duration. `timestamps_clamped` in the stats line counts these; a steadily rising value means an exporter's clock is wrong.
- **ClickHouse outages.** A failed insert is kept and retried with backoff (1s doubling to 30s) for as long as ClickHouse is unreachable, holding up to `-max-pending` flows (default 100000). Past that, new flows are dropped and counted as `dropped`. A batch ClickHouse itself refuses five times is discarded and counted as `lost`. An insert that times out after the server has already applied it can be written twice when retried.
- **Sampling.** Counters from sampled exporters are scaled by the sampling rate (NetFlow v5 header, v9/IPFIX options records, or a sampling interval carried in the flow record). Pass `-apply-sampling=false` to store the raw sampled counts.
- **Host names.** Use `-hosts` or `-hosts-file` for stable names; an entry whose address is not a valid IP is an error at startup. Reverse DNS (`-rdns`) runs in the background and never delays packet processing; until a lookup finishes, flows from a new exporter are labelled with its IP address.
- **Templates.** Templates are scoped to the exporter's source address and port plus observation domain, limited to 1024 per exporter address, and expire after an hour without being re-announced or used. `templates_rejected` and `missing_template` in the stats line show limits being hit or data arriving before its template.
- **Upgrading.** `-ch-db` is now honoured: tables are read and written in that database rather than always in `netflow`. If you ran with a different `-ch-db` before, your existing data is in `netflow`. The web UI now needs a sign-in method configured before it will start (see "Web UI Sign-In"), and the shipped systemd unit reads `/etc/conntrack-collector/web.json`. That unit will not start until both `web.json` and `clickhouse.env` exist in `/etc/conntrack-collector` (the start fails once with an assertion message rather than retrying), and it does not restart after the server rejects its configuration (exit status 78), so fix the file and start it again. OIDC sign-in now verifies the `id_token` signature, so the provider's discovery document must publish a `jwks_uri`.

## Testing

```bash
make test                                   # unit tests
go test ./internal/decoder -fuzz FuzzDecodePacket -fuzztime 30s

# Store tests against a real ClickHouse (each test uses a throwaway database;
# the user must be allowed to create and drop databases)
CLICKHOUSE_TEST_ADDR=127.0.0.1:9000 CLICKHOUSE_TEST_USER=netflow CLICKHOUSE_TEST_PASSWORD=your-password \
  go test ./internal/store -run Integration
```

## Packages (`.deb` / `.rpm`)

Split `.deb` and `.rpm` packages (`conntrack-collector`, `conntrack-collector-web`, and `flowctl` for `amd64`/`x86_64` and `arm64`/`aarch64`) are published on tagged GitHub releases so the collector, web explorer, and CLI can be installed and upgraded independently:

```bash
make package VERSION=0.1.0
# Outputs dist/*.deb and dist/*.rpm
```

Example EL/RHEL or Debian/Ubuntu install:

```bash
sudo dnf install ./dist/conntrack-collector-0.1.0-1.x86_64.rpm ./dist/flowctl-0.1.0-1.x86_64.rpm
# or on Debian/Ubuntu:
sudo apt install ./dist/conntrack-collector_0.1.0_amd64.deb ./dist/flowctl_0.1.0_amd64.deb
```

## License

Licensed under the [MIT License](LICENSE). Provided as-is without warranty.
