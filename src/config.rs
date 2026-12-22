//! TOML configuration for Tsunami.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub network: NetworkConfig,
    pub protocol: ProtocolConfig,
    pub http: HttpConfig,
    pub cleaning: CleaningConfig,
    pub statistics: StatisticsConfig,
    pub access_list: AccessListConfig,
    pub passkeys: PasskeysConfig,
    pub scrape_export: ScrapeExportConfig,
    pub snapshot: SnapshotConfig,
    pub ratelimit: RateLimitConfig,
    pub logging: LoggingConfig,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkConfig {
    pub use_ipv4: bool,
    pub use_ipv6: bool,
    /// UDP bind addresses (one per family).
    pub bind_ipv4: SocketAddr,
    pub bind_ipv6: SocketAddr,
    /// UDP socket receive buffer bytes (0 = OS default).
    pub socket_recv_buffer: usize,
    /// io_uring ring entries per socket worker (power of two).
    pub ring_size: u32,
    /// Socket worker threads. 0 = number of online CPUs.
    pub socket_workers: usize,
    /// RX backend: "io_uring" (default) or "af_packet" (kernel packet ring,
    /// lower overhead; parses L2/L3/L4 in userspace).
    pub rx_backend: String,
    /// Shards per IP family for the swarm store (power of two).
    pub swarm_shards: usize,
    /// Optional: bind additional UDP sockets? (not implemented; kept for parity)
    #[serde(skip)]
    pub _reserved: (),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ProtocolConfig {
    /// Announce interval we tell peers (seconds).
    pub peer_announce_interval: i32,
    /// Randomize the announced interval by ±this many seconds per response
    /// (0 = disabled). De-phases announce waves so peers don't all re-announce
    /// in the same window after a swarm event (new torrent, tracker restart).
    pub announce_jitter_secs: u32,
    /// Drop peers that haven't announced for this long (seconds).
    pub max_peer_age: u32,
    /// Max peers returned per announce.
    pub max_response_peers: usize,
    /// Max info hashes per scrape request (UDP + HTTP).
    pub max_scrape_torrents: usize,
    /// Connection-id validity window (seconds).
    pub max_connection_age: u64,
    /// Store peer_id per peer (enables HTTP compact=0 peer_id echo +
    /// per-peer client detail). Costs ~30 bytes/peer extra memory.
    pub store_peer_id: bool,
    /// Count announces per peer client for /api/stats client breakdown.
    pub client_stats: bool,
    /// Honor a client-supplied IP in the announce as the peer's swarm
    /// address (BEP-15 `ip` field / BEP-3 `ip=` param), for privacy-aware
    /// clients that announce through a relay or want a non-source address
    /// published. The connection source IP is still used for connection-id
    /// validation, rate limiting and access decisions — only the address
    /// handed to the swarm changes.
    ///
    /// OFF by default: enabling lets ANY client inject arbitrary IPs into
    /// peer lists (swarm poisoning). Only enable for a trusted peer
    /// population, ideally paired with the access list.
    pub allow_client_ip: bool,
    /// peer_id prefixes excluded from /api/stats top_clients — e.g.
    /// `["-TS"]` keeps loadgen/test traffic out of client stats.
    /// Protocol handling is unaffected; only the stats counter skips them.
    #[serde(default)]
    pub client_stats_ignore: Vec<String>,
    /// POST a JSON batch of announce lifecycle events (started/completed/
    /// stopped/paused) to this URL, for private-tracker integrations.
    /// Plain http:// only; empty = disabled.
    #[serde(default)]
    pub event_hook_url: String,
    /// Max queued hook events before new ones are dropped.
    #[serde(default = "default_event_hook_queue")]
    pub event_hook_queue: usize,
    /// Path to a 32-byte file holding the BEP-15 connection-id keyed-hash
    /// secret. When set, conn_ids use wall-clock timestamps and survive
    /// restarts (no reconnect storm on deploy). Empty = ephemeral key,
    /// ids invalidated on every restart. Delete the file to force-rotate
    /// (one reconnect wave, then stable again).
    #[serde(default)]
    pub conn_key_path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct HttpConfig {
    pub enable: bool,
    pub bind: SocketAddr,
    pub threads: usize,
    /// Max request body / header bytes.
    pub max_request_bytes: usize,
    /// Allow `GET /scrape` with no info_hash params to return stats for
    /// ALL tracked torrents (BEP-12 "full scrape"). HTTP only — see docs.
    pub full_scrape: bool,
    /// Optional source-IP allowlist (exact IPs or CIDRs) permitted to use
    /// full scrape. Only consulted when `full_scrape` is true and a
    /// `/scrape` request carries no `info_hash` params — per-hash scrapes
    /// stay public for everyone. Empty = unrestricted (anyone may full
    /// scrape); non-empty = only listed IPs, others get 403. The client IP
    /// is the same effective IP used for announce identity, i.e. the
    /// forwarded header value when `proxy_ip_header` is configured.
    pub full_scrape_allowlist: Vec<String>,
    /// Minimum seconds between full scrapes per client IP (0 = unlimited).
    /// Only applies to `/scrape` requests with no `info_hash` params.
    pub full_scrape_min_interval_secs: u64,
    /// Name of a header carrying the real client IP when Tsunami sits
    /// behind a reverse proxy / load balancer you control — e.g.
    /// "X-Forwarded-For" or "X-Real-IP". When set, the LAST address in
    /// that header is used as the client IP for announce/scrape/`/bep15`/
    /// WebSocket instead of the TCP peer address, so peers register their
    /// true IP rather than the proxy's.
    ///
    /// The last (rightmost) entry is the one your trusted proxy appended —
    /// earlier entries are client-supplied and spoofable. For multi-proxy
    /// chains have the last proxy overwrite the header. Leave empty to use
    /// the TCP peer address. ONLY enable when the proxy always sets or
    /// overwrites this header — otherwise clients can spoof it to forge
    /// peer identity and evade per-IP controls.
    pub proxy_ip_header: String,
    /// Serve a self-contained HTML stats dashboard at `/` and `/dashboard`.
    /// It only exposes the same data as the public JSON APIs.
    pub dashboard: bool,
    /// HTTP Basic-auth username for admin/stats routes (`/api/*`, `/metrics`,
    /// `/dashboard`, `/`). Leave empty to disable password auth. The public
    /// tracker endpoints (`/announce`, `/scrape`, `/bep15`, WebSocket) are
    /// never gated — peers must reach them.
    pub admin_user: String,
    /// HTTP Basic-auth password for admin routes. Store the config file
    /// securely — this is plaintext.
    pub admin_password: String,
    /// Optional source-IP allowlist for admin routes: exact IPs or CIDRs
    /// (e.g. "10.0.0.0/8", "192.168.1.5", "fd00::/8"). Matching IPs bypass
    /// password auth entirely (for Prometheus/Grafana/monitoring). Empty =
    /// no IP-based bypass.
    pub admin_allowlist: Vec<String>,
    /// Mask peer IPs in the stats API (`/api/torrent/{hash}` peer lists)
    /// so dashboards/public consumers see only the first and last parts:
    /// IPv4 `a.b.c.d` -> `a.xxx.xxx.d`, IPv6 -> `s0:s1:xxxx:xxxx::s7`. Tracker protocol
    /// responses (announce/scrape/WS/`/bep15`) always carry full IPs —
    /// peers need them to connect. Set false to expose full IPs.
    pub mask_peer_ips: bool,
    /// Max complete WebSocket announce messages per connection per second
    /// (fixed window). Protects the WS endpoint from per-connection floods;
    /// legit clients send one announce per interval. 0 = unlimited.
    pub websocket_msgs_per_sec: u32,
    /// Max concurrent HTTP connections across all `http.threads` accept
    /// threads; every accepted connection runs on its own thread. Over-limit
    /// connections are rejected with 503 and counted as `blocked`.
    /// WebSocket sessions hold their slot until they close. 0 = unlimited.
    pub max_connections: usize,
    /// Max concurrent connections per TCP source IP — the real peer address,
    /// never the forwarded header. 0 = unlimited.
    pub max_connections_per_ip: usize,
    /// Total seconds a connection may stay open, covering headers, body and
    /// response — cuts off slowloris-style dribble attacks. The per-read
    /// timeout still applies. 0 = no total deadline.
    pub conn_timeout_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct CleaningConfig {
    /// Seconds between cleaning passes.
    pub interval: u64,
    /// Cleaner threads (each handles a strided subset of shards).
    pub threads: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct StatisticsConfig {
    /// Print a stats summary to the log this often (seconds). 0 = disabled.
    pub log_interval: u64,
    /// Write a JSON stats snapshot to this path every log_interval.
    /// Empty = disabled.
    pub write_json_to: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct AccessListConfig {
    /// "off" | "allow" | "deny"
    pub mode: String,
    /// Path to file with hex info hashes (40 chars), one per line, '#' comments.
    pub file: PathBuf,
    /// Reload on SIGHUP.
    pub reload_on_sighup: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct ScrapeExportConfig {
    pub enable: bool,
    /// Write full scrape (infohash seeders leechers per line) this often
    /// (in cleaning cycles). 0 = every cycle.
    pub every_cycles: usize,
    pub path: PathBuf,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct SnapshotConfig {
    /// Periodically dump peer state and restore it on startup.
    pub enable: bool,
    /// Snapshot file path.
    pub path: PathBuf,
    /// Seconds between periodic snapshots (0 = only on shutdown).
    pub interval_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct RateLimitConfig {
    /// Max announce requests/sec PER SOCKET WORKER (0 = unlimited).
    /// Effective global ceiling ≈ value × socket_workers.
    pub announce_per_sec: u64,
    /// Max scrape requests/sec PER SOCKET WORKER (0 = unlimited).
    pub scrape_per_sec: u64,
    /// Token-bucket burst allowance as a multiple of the per-second rate
    /// (1.0 = one second of burst, 2.0 = two seconds). Min 1.0.
    pub burst: f64,
    /// Max BEP-15 connect requests/sec PER SOURCE IP, global across all
    /// socket workers (0 = unlimited). Connects carry no peer_id so they
    /// can't be signature-filtered; legit clients reconnect rarely since a
    /// conn_id is per-IP and lives for max_connection_age.
    pub connect_per_sec_per_ip: f64,
    /// Burst capacity for the per-IP connect bucket, in seconds of rate
    /// (e.g. 120 = absorb 120 seconds' worth of connects instantly, useful
    /// for CGNAT reconnect waves after a restart).
    pub connect_burst_secs: f64,
}

/// Private-tracker style passkeys for `GET /announce/<passkey>`.
///
/// TOML shape:
/// ```toml
/// [passkeys]
/// "user-secret" = ["<40-char-hex-info_hash>", ...]  # empty list = all torrents
/// ```
/// A valid passkey bypasses the info-hash access list for the torrents it is
/// bound to. Announce requests without a passkey are unaffected.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct PasskeysConfig {
    #[serde(flatten)]
    pub keys: HashMap<String, Vec<String>>,
}

impl Default for PasskeysConfig {
    fn default() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    /// log crate level filter: error|warn|info|debug|trace
    pub level: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            network: NetworkConfig::default(),
            protocol: ProtocolConfig::default(),
            http: HttpConfig::default(),
            cleaning: CleaningConfig::default(),
            statistics: StatisticsConfig::default(),
            access_list: AccessListConfig::default(),
            passkeys: PasskeysConfig::default(),
            scrape_export: ScrapeExportConfig::default(),
            snapshot: SnapshotConfig::default(),
            ratelimit: RateLimitConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl Default for NetworkConfig {
    fn default() -> Self {
        Self {
            use_ipv4: true,
            use_ipv6: true,
            bind_ipv4: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 3000),
            bind_ipv6: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 3000),
            socket_recv_buffer: 8_000_000,
            ring_size: 512,
            socket_workers: 0,
            rx_backend: "io_uring".to_string(),
            swarm_shards: 64,
            _reserved: (),
        }
    }
}

fn default_event_hook_queue() -> usize {
    4096
}

impl Default for ProtocolConfig {
    fn default() -> Self {
        Self {
            peer_announce_interval: 900,
            announce_jitter_secs: 0,
            event_hook_url: String::new(),
            event_hook_queue: 4096,
            max_peer_age: 1800,
            max_response_peers: 50,
            max_scrape_torrents: 70,
            max_connection_age: 4 * 3600,
            store_peer_id: false,
            client_stats: true,
            allow_client_ip: false,
            client_stats_ignore: Vec::new(),
            conn_key_path: String::new(),
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            enable: true,
            bind: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080),
            threads: 4,
            max_request_bytes: 256 * 1024,
            full_scrape: false,
            full_scrape_allowlist: Vec::new(),
            full_scrape_min_interval_secs: 0,
            proxy_ip_header: String::new(),
            dashboard: true,
            admin_user: String::new(),
            admin_password: String::new(),
            admin_allowlist: Vec::new(),
            mask_peer_ips: true,
            websocket_msgs_per_sec: 50,
            max_connections: 256,
            max_connections_per_ip: 32,
            conn_timeout_secs: 30,
        }
    }
}

impl Default for CleaningConfig {
    fn default() -> Self {
        Self {
            interval: 60,
            threads: 2,
        }
    }
}

impl Default for StatisticsConfig {
    fn default() -> Self {
        Self {
            log_interval: 60,
            write_json_to: PathBuf::new(),
        }
    }
}

impl Default for AccessListConfig {
    fn default() -> Self {
        Self {
            mode: "off".into(),
            file: PathBuf::from("access_list.txt"),
            reload_on_sighup: true,
        }
    }
}

impl Default for ScrapeExportConfig {
    fn default() -> Self {
        Self {
            enable: false,
            every_cycles: 10,
            path: PathBuf::from("scrape_export.txt"),
        }
    }
}

impl Default for SnapshotConfig {
    fn default() -> Self {
        Self {
            enable: false,
            path: PathBuf::from("tsunami.snap"),
            interval_secs: 300,
        }
    }
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            announce_per_sec: 0,
            scrape_per_sec: 0,
            burst: 1.0,
            connect_per_sec_per_ip: 0.0,
            connect_burst_secs: 120.0,
        }
    }
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".into(),
        }
    }
}

impl Config {
    /// Sanity-check the loaded config; logs warnings for values that are
    /// almost certainly mistakes. Non-fatal — the tracker still runs.
    pub fn validate(&self) {
        let p = &self.protocol;
        if p.peer_announce_interval <= 0 {
            log::warn!(
                "protocol.peer_announce_interval = {} — announce responses need a positive interval",
                p.peer_announce_interval
            );
        } else if p.announce_jitter_secs as i64 > p.peer_announce_interval as i64 / 2 {
            log::warn!(
                "protocol.announce_jitter_secs ({}) exceeds half of peer_announce_interval ({}) — jitter will dominate the interval",
                p.announce_jitter_secs,
                p.peer_announce_interval
            );
        }
        if p.max_connection_age == 0 {
            log::warn!("protocol.max_connection_age = 0 — connection ids expire immediately");
        }
        if p.peer_announce_interval > 0
            && (p.max_peer_age as u64) < (p.peer_announce_interval as u64) * 2
        {
            log::warn!(
                "protocol.max_peer_age ({}) is under 2x peer_announce_interval ({}) — peers may expire between announces",
                p.max_peer_age,
                p.peer_announce_interval
            );
        }
        // Scrape wire size is ~16 + 20B/hash; RX buffers cap at 2048B
        // (udp REQUEST_BUF_LEN), so hashes past ~100 can't be received.
        if p.max_scrape_torrents > 100 {
            log::warn!(
                "protocol.max_scrape_torrents = {} — scrape requests need ~{}B but RX buffers cap at 2048B; hashes beyond ~100 are silently truncated",
                p.max_scrape_torrents,
                16 + p.max_scrape_torrents * 20
            );
        }
        if self.network.socket_workers > 4096 {
            log::warn!(
                "network.socket_workers = {} — each worker owns rings, sockets and threads; likely a mistake",
                self.network.socket_workers
            );
        }
        if self.network.swarm_shards > (1 << 20) {
            log::warn!(
                "network.swarm_shards = {} — each shard allocates locks and maps; likely a mistake",
                self.network.swarm_shards
            );
        }
        let am = self.access_list.mode.to_ascii_lowercase();
        if !am.is_empty()
            && !matches!(
                am.as_str(),
                "off" | "allow" | "whitelist" | "white" | "deny" | "blacklist" | "black"
            )
        {
            log::warn!(
                "access_list.mode '{}' is not recognized — treated as \"off\"",
                self.access_list.mode
            );
        }
        if !self.protocol.conn_key_path.is_empty() {
            let key_path = std::path::Path::new(&self.protocol.conn_key_path);
            if let Some(parent) = key_path.parent() {
                if !parent.as_os_str().is_empty() && !parent.exists() {
                    log::warn!(
                        "protocol.conn_key_path parent directory {} does not exist — key won't persist",
                        parent.display()
                    );
                }
            }
        }
        if self.http.max_request_bytes < 4096 {
            log::warn!(
                "http.max_request_bytes = {} — large scrape URLs may not fit",
                self.http.max_request_bytes
            );
        }
    }

    pub fn load(path: Option<&str>) -> anyhow::Result<Self> {
        match path {
            Some(p) => {
                let text = std::fs::read_to_string(p)
                    .map_err(|e| anyhow::anyhow!("read config {}: {}", p, e))?;
                let cfg: Config = toml::from_str(&text)
                    .map_err(|e| anyhow::anyhow!("parse config {}: {}", p, e))?;
                Ok(cfg)
            }
            None => {
                // try tsunami.toml then default
                if std::path::Path::new("tsunami.toml").exists() {
                    Self::load(Some("tsunami.toml"))
                } else {
                    Ok(Config::default())
                }
            }
        }
    }
}
