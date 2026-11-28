-- All objects are created in the database the connection selects (-ch-db).
-- The database itself is created by store.OpenAndInit.

CREATE TABLE IF NOT EXISTS flows
(
    received_at       DateTime64(3, 'UTC'),
    flow_start        DateTime64(3, 'UTC'),
    flow_end          DateTime64(3, 'UTC'),
    exporter_ip       IPv6,
    host              LowCardinality(String),
    protocol_version  LowCardinality(String), -- ipfix, nfv9, nfv5
    observation_domain UInt32,
    ip_version        UInt8,                  -- 4 or 6, or 0 when the record carried no address
    src_ip            IPv6,
    dst_ip            IPv6,
    src_port          UInt16,
    dst_port          UInt16,
    post_nat_src_ip   IPv6,
    post_nat_dst_ip   IPv6,
    post_nat_src_port UInt16,
    post_nat_dst_port UInt16,
    has_nat           UInt8,
    proto             UInt8,
    tcp_flags         UInt8,
    packets           UInt64,
    bytes             UInt64,
    ingress_ifindex   UInt32,
    egress_ifindex    UInt32,
    tos               UInt8,
    src_as            UInt32,
    dst_as            UInt32,
    next_hop          IPv6,
    sampler_id        UInt32,

    INDEX idx_src_ip  src_ip          TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dst_ip  dst_ip          TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_nat_src post_nat_src_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_nat_dst post_nat_dst_ip TYPE bloom_filter(0.01) GRANULARITY 4,
    INDEX idx_dport   dst_port        TYPE minmax             GRANULARITY 4
)
ENGINE = MergeTree()
PARTITION BY toYYYYMMDD(flow_end)
ORDER BY (host, flow_end, proto, src_ip, dst_ip)
TTL toDateTime(flow_end) + INTERVAL 365 DAY DELETE
SETTINGS index_granularity = 8192;

-- Per-minute pre-aggregation for unfiltered statistics. It keeps src_ip,
-- dst_ip and dst_port so the top-talker and top-port lists can be answered
-- from it, which means it only shrinks where several flows in a minute share
-- all three. It is a pre-aggregated copy, not a compact summary.
CREATE TABLE IF NOT EXISTS flows_1m
(
    minute           DateTime('UTC'),
    host             LowCardinality(String),
    protocol_version LowCardinality(String),
    proto            UInt8,
    ip_version       UInt8,
    src_ip           IPv6,
    dst_ip           IPv6,
    dst_port         UInt16,
    has_nat          UInt8,
    packets          UInt64,
    bytes            UInt64,
    flow_count       UInt64
)
ENGINE = SummingMergeTree()
PARTITION BY toYYYYMM(minute)
ORDER BY (host, minute, proto, ip_version, src_ip, dst_ip, dst_port, has_nat, protocol_version)
TTL minute + INTERVAL 365 DAY DELETE;

CREATE MATERIALIZED VIEW IF NOT EXISTS flows_1m_mv
TO flows_1m
AS SELECT
    toStartOfMinute(flow_end) AS minute,
    host,
    protocol_version,
    proto,
    ip_version,
    src_ip,
    dst_ip,
    dst_port,
    has_nat,
    sum(packets) AS packets,
    sum(bytes) AS bytes,
    count() AS flow_count
FROM flows
GROUP BY
    minute,
    host,
    protocol_version,
    proto,
    ip_version,
    src_ip,
    dst_ip,
    dst_port,
    has_nat;
