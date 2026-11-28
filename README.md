# Conntrack Collector (`conntrack-collector`)

Decoupled NetFlow v5 / NetFlow v9 / IPFIX (v10) collector, ClickHouse storage backend, CLI query tool (`flowctl`), and web explorer (`conntrack-collector-web`). Designed as the companion collector to [`conntrack-netflow`](https://github.com/sogasawara/conntrack-netflow) while also ingesting NetFlow v5 and v9 from routers and switches.

## Architecture

- **`conntrack-collector`** (`cmd/collector`) — UDP ingest daemon listening on `:9995`, decoding NetFlow v5, NetFlow v9, and IPFIX (including pre/post-NAT tuples, IPv4/IPv6, SNMP ifIndexes, ASNs, and millisecond timestamps) and batch-inserting into ClickHouse.
- **`conntrack-collector-web`** (`cmd/web`) — Standalone HTTP API and embedded web UI reading from ClickHouse independently so UI updates or restarts never drop UDP flow packets.
- **`flowctl`** (`cmd/flowctl`) — CLI for querying active hosts, summaries, top talkers/ports, and filtered flows (`table`, `json`, `csv`).
- **ClickHouse** (`internal/store/schema.sql`) — Daily-partitioned `MergeTree` table (`netflow.flows`) with IPv6/IPv4-mapped Bloom filter indexes, 365-day TTL, and a 1-minute `SummingMergeTree` materialized view (`netflow.flows_1m`).

## Quick Start

### 1. Start ClickHouse

```bash
docker run -d --name clickhouse --restart unless-stopped \
  --ulimit nofile=262144:262144 \
  -p 8123:8123 -p 9000:9000 \
  -v /data/clickhouse:/var/lib/clickhouse \
  -e CLICKHOUSE_DB=netflow \
  -e CLICKHOUSE_USER=netflow \
  -e CLICKHOUSE_PASSWORD=your-password \
  -e CLICKHOUSE_DEFAULT_ACCESS_MANAGEMENT=1 \
  clickhouse/clickhouse-server:latest
```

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

# Start UDP collector (auto-creates ClickHouse tables on first run)
./bin/conntrack-collector -listen :9995 -hosts 192.168.1.1=router,192.168.1.20=switch

# Start decoupled Web UI on another process/host
./bin/conntrack-collector-web -listen :8090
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
