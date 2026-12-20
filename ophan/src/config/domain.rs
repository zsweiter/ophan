use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ahash::AHashMap;
use flatkit::net::HostAddr;
use flatkit::sizes::ByteSize;
use flatkit::str::ImmerStr;
use http::{HeaderName, HeaderValue, Version, header};
use ophan_net::http::HttpMethodSet;
use ophan_net::tls::{ALPN, TlsVersion};
use ophan_sec::TrustedProxies;
use ophan_sec::l4::{ListenerFirewall, XdpPortRules};
use ophan_sec::l7::WafConfig;
use pingora::http::RequestHeader;

use crate::balancer::BalanceStrategy;
use crate::config::dsl::ConfigFileTracker;
use crate::middlewares::auth::AuthConfig;
use crate::middlewares::cors::CorsConfig;
use crate::middlewares::helmet::HelmetConfig;
use crate::middlewares::limiter::LimiterConfig;
use crate::middlewares::rewrites::UriRewrite;
use crate::routing::params::{ParamSpans, ParamTemplate};

/// Top-level configuration for an Ophan gateway instance.
#[derive(Debug, Clone)]
pub struct OphanConfig {
    pub master: MasterConfig,
    pub gateways: AHashMap<ImmerStr, GatewayConfig>,

    pub listeners: Box<[Arc<ListenerConfig>]>,
    pub upstreams: Box<[Arc<UpstreamConfig>]>,

    pub master_tracker: Option<ConfigFileTracker>,
    pub gateway_trackers: AHashMap<ImmerStr, ConfigFileTracker>,
}

/// Master process configuration (process name, workers, logging, admin endpoint, lifecycle).
#[derive(Debug, Clone)]
pub struct MasterConfig {
    pub name: ImmerStr,
    pub user: Option<String>,
    pub workers: usize,
    pub pid: Option<String>,
    /// Soft limit of open files to set at startup; `None` raises it to the hard limit.
    pub max_open_files: Option<u64>,
    pub includes: Box<[String]>,
    pub log: LogConfig,
    pub admin: Option<AdminConfig>,
    pub shutdown: ShutdownConfig,
    pub reload: ReloadConfig,
    pub tracing: TracingConfig,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogFormat {
    #[default]
    Text,
    Json,
}

impl FromStr for LogFormat {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "text" => Ok(Self::Text),
            "json" => Ok(Self::Json),
            _ => Err(format!("invalid log format '{s}', expected 'text' or 'json'")),
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LogLevel {
    Error,
    #[default]
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        }
    }
}

impl FromStr for LogLevel {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "error" => Ok(Self::Error),
            "warn" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            _ => Err(format!("invalid log level '{s}', expected error, warn, info, debug or trace")),
        }
    }
}

/// Where log lines are written.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LogOutput {
    #[default]
    Stderr,
    Stdout,
    File(String),
}

impl From<&str> for LogOutput {
    fn from(value: &str) -> Self {
        match value {
            "stderr" => Self::Stderr,
            "stdout" => Self::Stdout,
            path => Self::File(path.to_string()),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LogConfig {
    pub format: LogFormat,
    pub level: LogLevel,
    pub output: LogOutput,
    /// `None` when the access log is disabled.
    pub access_log: Option<LogOutput>,
}

/// Admin listener serving metrics and health probes, apart from the gateway traffic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminConfig {
    pub listen: ListenerAddress,
    /// Path of the Prometheus metrics, `None` when disabled.
    pub metrics: Option<String>,
    /// Prefix of the `live`, `ready` and `startup` probes, `None` when disabled.
    pub health: Option<String>,
}

impl AdminConfig {
    pub const DEFAULT_METRICS_PATH: &str = "/metrics";
    pub const DEFAULT_HEALTH_PATH: &str = "/";
    pub const PROBES: [&str; 3] = ["/livez", "/readyz", "/startupz"];

    /// Path of `probe` (one of [`Self::PROBES`]) under the `health` prefix.
    pub fn probe_path(health: &str, probe: &str) -> String {
        format!("{}{probe}", health.trim_end_matches('/'))
    }
}

/// Termination sequence after `SIGTERM`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShutdownConfig {
    /// Time the process keeps accepting connections, already reporting not ready, so the
    /// orchestrator stops routing to it before the listeners close.
    pub drain_delay: Duration,
    /// Time in-flight requests get to finish once the listeners are closed.
    pub timeout: Duration,
}

impl Default for ShutdownConfig {
    fn default() -> Self {
        Self { drain_delay: Duration::ZERO, timeout: Duration::from_secs(3) }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReloadConfig {
    /// Interval at which the configuration files are checked for changes, `None` to only
    /// reload on `SIGHUP`.
    pub watch: Option<Duration>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TracePropagation {
    pub w3c: bool,
    pub b3: bool,
}

impl TracePropagation {
    pub fn is_enabled(self) -> bool {
        self.w3c || self.b3
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct OtlpConfig {
    pub endpoint: String,
    /// Fraction of the traces started by ophan that are exported, from 0 to 1.
    pub sample: f64,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct TracingConfig {
    pub propagation: TracePropagation,
    pub otlp: Option<OtlpConfig>,
}

/// Configuration for a single gateway instance with its listeners, upstreams, routes and trusted proxies.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub name: ImmerStr,
    pub listeners: Box<[Arc<ListenerConfig>]>,
    pub upstreams: Box<[Arc<UpstreamConfig>]>,
    pub routes: Box<[Arc<RoutesConfig>]>,
}

// ============================================================================
// TLS / SECURITY
// ============================================================================

/// Listener security mode: plaintext TCP or TLS with certificate configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum SecurityConfig {
    #[default]
    Plaintext,
    Tls {
        certs: TlsCerts,
        alpn_protocols: Option<ALPN>,
        min_version: TlsVersion,
    },
}

impl From<SecurityConfig> for Option<pingora::listeners::tls::TlsSettings> {
    fn from(config: SecurityConfig) -> Self {
        match config {
            SecurityConfig::Plaintext => None,
            SecurityConfig::Tls { certs, alpn_protocols, min_version } => {
                let mut tls_settings = pingora::listeners::tls::TlsSettings::new();
                if alpn_protocols.is_some_and(|proto| proto == ALPN::H2H1) {
                    tls_settings.enable_h2();
                }

                tls_settings.set_cert(&certs.cert, &certs.key);
                tls_settings.set_policy(pingora::tls::S2NPolicy::from_version(min_version.to_s2n_policy()).unwrap()); // safety unwrap

                if let Some(ca) = certs.client_ca {
                    tls_settings.set_ca(pingora::protocols::tls::CaType::new(ca));
                }

                tls_settings.set_client_auth_required(certs.client_auth_required);

                Some(tls_settings)
            },
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsCerts {
    pub cert: String,
    pub key: String,
    pub client_ca: Option<Vec<u8>>, // CLIENT PEM bytes
    pub client_ca_path: Option<String>,
    pub client_auth_required: bool,
    /// Contents of the certificate, key and client CA files when the configuration was loaded.
    pub fingerprint: u64,
}

impl TlsCerts {
    /// Fingerprint of the files as they are on disk now, `None` when one cannot be read.
    pub fn current_fingerprint(&self) -> Option<u64> {
        let cert = std::fs::read(&self.cert).ok()?;
        let key = std::fs::read(&self.key).ok()?;
        let client_ca = match &self.client_ca_path {
            Some(path) => Some(std::fs::read(path).ok()?),
            None => None,
        };

        Some(tls_fingerprint(&cert, &key, client_ca.as_deref()))
    }
}

pub fn tls_fingerprint(cert: &[u8], key: &[u8], client_ca: Option<&[u8]>) -> u64 {
    contents_fingerprint([cert, key, client_ca.unwrap_or_default()])
}

pub fn contents_fingerprint<'a>(contents: impl IntoIterator<Item = &'a [u8]>) -> u64 {
    use std::hash::{Hash, Hasher};

    let mut hasher = std::hash::DefaultHasher::new();
    for content in contents {
        content.hash(&mut hasher);
    }
    hasher.finish()
}

// ============================================================================
// TRANSPORT / PROTOCOL
// ============================================================================

/// ### Supported Input Syntaxes (`from -> to`):
///
/// | Input Format (`&str`) | Identified Type | Internal Behavior / Destination |
/// | :--- | :--- | :--- |
/// | `unix:/path/to/socket` | `NetworkTransport::Uds` | Unix Domain Sockets (Unix platforms only). |
/// | `:8080` / `:443` | `NetworkTransport::Tcp` | Short syntax. Maps to `0.0.0.0:PORT` (All interfaces). |
/// | `127.0.0.1:8080` | `NetworkTransport::Tcp` | Classic IP:Port pair (Supports structured IPv4 and IPv6). |
/// | `127.0.1.0` | `NetworkTransport::Tcp` | Raw IP without port. Assigns default port `80`. |
/// | `azure.com:443` | `NetworkTransport::Host` | DNS Domain name (Delegated to `HostAddr`). |
///
/// ### Constraints and Errors:
/// - Empty strings or strings consisting only of whitespace will return an error.
/// - Ports outside the mathematical 16-bit range ($1 \leq \text{port} \leq 65535$) will fail parsing.
/// - Port `0` is explicitly forbidden to prevent unpredictable dynamic Kernel assignments.
/// - Using the `unix:` prefix on unsupported operating systems (e.g., Windows) will return a compilation/runtime error.
///
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkTransport {
    Tcp(SocketAddr),
    Host(HostAddr),
    #[cfg(unix)] // only available in unix systems
    Uds(String),
}

#[cfg(target_os = "linux")]
const UDS_PATH_MAX: usize = 108;
#[cfg(not(target_os = "linux"))]
const UDS_PATH_MAX: usize = 104;

impl FromStr for NetworkTransport {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let value = value.trim();
        if value.is_empty() {
            return Err("network transport cannot be empty".to_string());
        }

        if let Some(path) = value.strip_prefix("unix:") {
            if path.is_empty() {
                return Err("invalid unix domain socket path, expected unix:/path/to/socket".to_string());
            }

            // `sockaddr_un.sun_path` holds 108 bytes on Linux (104 on BSD/macOS), including the NUL.
            if path.len() >= UDS_PATH_MAX {
                return Err(format!(
                    "unix domain socket path is {} bytes, it must be shorter than {UDS_PATH_MAX}: {path}",
                    path.len()
                ));
            }

            #[cfg(unix)]
            {
                return Ok(Self::Uds(path.into()));
            }

            #[cfg(not(unix))]
            {
                return Err(format!("unix domain sockets are not supported on this platform: '{value}'"));
            }
        }

        if let Some(port_str) = value.strip_prefix(':') {
            let port = port_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port syntax or out of range (0-65535): '{value}'"))?;

            if port == 0 {
                return Err("port 0 is reserved and cannot be used for explicit routing".to_string());
            }

            return Ok(Self::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port)));
        }

        if let Ok(addr) = value.parse::<SocketAddr>() {
            return Ok(Self::Tcp(addr));
        }

        if let Ok(ip) = value.parse::<IpAddr>() {
            return Ok(Self::Tcp(SocketAddr::new(ip, 80)));
        }

        let host = value.parse::<HostAddr>().map_err(|e| format!("invalid network address '{value}': {e}"))?;

        Ok(Self::Host(host))
    }
}

impl TryFrom<&str> for NetworkTransport {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl NetworkTransport {
    pub fn port(&self) -> Option<u16> {
        match self {
            Self::Tcp(addr) => Some(addr.port()),
            Self::Host(addr) => Some(addr.port),
            #[cfg(unix)]
            Self::Uds(_) => None,
        }
    }

    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Tcp(addr) => Some(addr.ip()),
            _ => None,
        }
    }

    pub fn host_str(&self) -> Option<&str> {
        match self {
            Self::Tcp(_) => None,
            Self::Host(addr) => Some(addr.host()),
            #[cfg(unix)]
            Self::Uds(path) => Some(path.as_str()),
        }
    }

    pub fn is_uds(&self) -> bool {
        #[cfg(unix)]
        {
            matches!(self, Self::Uds(_))
        }
        #[cfg(not(unix))]
        {
            false
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenerAddress {
    Tcp(SocketAddr),
    #[cfg(unix)] // only available in unix systems
    Uds(String),
}

impl TryFrom<NetworkTransport> for ListenerAddress {
    type Error = String;

    fn try_from(value: NetworkTransport) -> Result<Self, Self::Error> {
        match value {
            NetworkTransport::Tcp(addr) => Ok(Self::Tcp(addr)),

            #[cfg(unix)]
            NetworkTransport::Uds(path) => Ok(Self::Uds(path)),
            NetworkTransport::Host(host) => Err(format!("listener addresses must use an IP address, got hostname '{}'", host)),
        }
    }
}

impl FromStr for ListenerAddress {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        ListenerAddress::try_from(NetworkTransport::from_str(value)?)
    }
}

impl TryFrom<&str> for ListenerAddress {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetworkProtocol {
    Http1 { allow_websocket_upgrade: bool },
    Http2 { mode: Http2Mode },
}

impl Default for NetworkProtocol {
    fn default() -> Self {
        Self::Http1 { allow_websocket_upgrade: false }
    }
}

impl NetworkProtocol {
    #[inline]
    pub const fn is_http1(&self) -> bool {
        matches!(self, Self::Http1 { .. })
    }

    #[inline]
    pub const fn is_http2(&self) -> bool {
        matches!(self, Self::Http2 { .. })
    }

    #[inline]
    pub const fn is_websocket(&self) -> bool {
        matches!(self, Self::Http1 { allow_websocket_upgrade: true })
    }

    #[inline]
    pub const fn is_grpc(&self) -> bool {
        matches!(self, Self::Http2 { mode: Http2Mode::Grpc })
    }

    #[inline]
    pub const fn http2_mode(&self) -> Option<Http2Mode> {
        match self {
            Self::Http2 { mode } => Some(*mode),
            _ => None,
        }
    }

    #[inline]
    pub const fn allow_websocket_upgrade(&self) -> bool {
        match self {
            Self::Http1 { allow_websocket_upgrade } => *allow_websocket_upgrade,
            _ => false,
        }
    }
}

impl FromStr for NetworkProtocol {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "http1" | "h1" => Ok(NetworkProtocol::Http1 { allow_websocket_upgrade: false }),
            "websocket" | "ws" => Ok(NetworkProtocol::Http1 { allow_websocket_upgrade: true }),
            "http2" | "h2" => Ok(NetworkProtocol::Http2 { mode: Http2Mode::Standard }),
            "grpc" => Ok(NetworkProtocol::Http2 { mode: Http2Mode::Grpc }),
            _ => Err(format!("invalid protocol '{s}': expected http1, http2, websocket, or grpc")),
        }
    }
}

impl TryFrom<&str> for NetworkProtocol {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        value.parse()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Http2Mode {
    #[default]
    Standard,
    Grpc,
}

impl Http2Mode {
    pub const fn is_standard(self) -> bool {
        matches!(self, Self::Standard)
    }

    pub const fn is_grpc(self) -> bool {
        matches!(self, Self::Grpc)
    }
}

/// Protocol a client request is made with, as a route sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RequestProtocol {
    WebSocket,
    Grpc,
    #[default]
    Http1,
    Http2,
}

impl From<&RequestHeader> for RequestProtocol {
    #[inline]
    fn from(request: &RequestHeader) -> Self {
        Self::from_header(request)
    }
}

impl RequestProtocol {
    /// Detects the protocol of `request`: WebSocket upgrade, gRPC call, or HTTP version.
    #[inline]
    pub fn from_header(request: &RequestHeader) -> Self {
        if Self::is_websocket_upgrade(request) {
            return Self::WebSocket;
        }

        if Self::is_grpc(&request.headers) {
            return Self::Grpc;
        }

        match request.version {
            Version::HTTP_2 => Self::Http2,
            _ => Self::Http1,
        }
    }

    /// The upgrades pingora forwards as WebSocket (`H1UpgradePolicy::WebSocketOnly`): an
    /// HTTP/1.1 request whose `Upgrade` is `websocket`. Pingora adds the `Connection: Upgrade`
    /// a request lacks, so every request it would tunnel has to be classified as WebSocket here;
    /// a stricter check would let it through as plain HTTP, past the route's protocols and the
    /// `Origin` check.
    #[inline]
    fn is_websocket_upgrade(request: &RequestHeader) -> bool {
        request.version == Version::HTTP_11
            && request
                .headers
                .get(header::UPGRADE)
                .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"))
    }

    #[inline]
    fn is_grpc(headers: &http::HeaderMap) -> bool {
        const PREFIX: &[u8] = b"application/grpc";

        headers.get(header::CONTENT_TYPE).is_some_and(|value| {
            let bytes = value.as_bytes();
            if bytes.len() < PREFIX.len() {
                return false;
            }

            let (head, rest) = bytes.split_at(PREFIX.len());
            if !head.eq_ignore_ascii_case(PREFIX) {
                return false;
            }

            // Accept exact match, `+proto`/`+json`, or parameters like `; charset=utf-8`.
            matches!(rest.first(), None | Some(b'+' | b';'))
        })
    }
}

/// Client protocols a route accepts. An empty set accepts every protocol but WebSocket, which
/// a route only accepts when it lists it.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RouteProtocols(u8);

impl RouteProtocols {
    const HTTP1: u8 = 1;
    const HTTP2: u8 = 1 << 1;
    const WEBSOCKET: u8 = 1 << 2;
    const GRPC: u8 = 1 << 3;

    pub fn new(protocols: &[NetworkProtocol]) -> Self {
        Self(protocols.iter().fold(0, |bits, protocol| bits | Self::bit_of(protocol)))
    }

    const fn bit_of(protocol: &NetworkProtocol) -> u8 {
        match protocol {
            NetworkProtocol::Http1 { allow_websocket_upgrade: false } => Self::HTTP1,
            NetworkProtocol::Http1 { allow_websocket_upgrade: true } => Self::WEBSOCKET,
            NetworkProtocol::Http2 { mode: Http2Mode::Standard } => Self::HTTP2,
            NetworkProtocol::Http2 { mode: Http2Mode::Grpc } => Self::GRPC,
        }
    }

    #[inline]
    pub const fn is_any(self) -> bool {
        self.0 == 0
    }

    #[inline]
    pub const fn accepts(self, protocol: RequestProtocol) -> bool {
        let bit = match protocol {
            RequestProtocol::Http1 => Self::HTTP1,
            RequestProtocol::Http2 => Self::HTTP2,
            RequestProtocol::WebSocket => Self::WEBSOCKET,
            RequestProtocol::Grpc => Self::GRPC,
        };
        match self.is_any() {
            true => bit != Self::WEBSOCKET,
            false => self.0 & bit != 0,
        }
    }

    #[inline]
    pub const fn is_grpc_only(self) -> bool {
        self.0 == Self::GRPC
    }
}

// ============================================================================
// LISTENER
// ============================================================================

/// Interfaces where the XDP program drops the connections the listener `firewall` rejects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenerXdp {
    pub ifaces: Box<[ImmerStr]>,
    pub rules: XdpPortRules,
}

#[derive(Debug, Clone)]
pub struct ListenerConfig {
    pub name: ImmerStr,
    pub address: ListenerAddress,
    pub protocols: Box<[NetworkProtocol]>,
    pub security: SecurityConfig,
    pub connection: ConnectionConfig,
    /// Connection access control, evaluated against the socket address.
    pub firewall: Option<Arc<ListenerFirewall>>,
    /// The same rules, also enforced in the kernel by the XDP program.
    pub xdp: Option<Arc<ListenerXdp>>,
    /// Original client address behind edge proxies.
    pub trusted_proxies: Option<Arc<TrustedProxies>>,
    /// File mode of a unix socket listener.
    pub permissions: Option<u32>,
}

impl ListenerConfig {
    pub fn new(name: String, address: ListenerAddress) -> Self {
        Self {
            name: name.into(),
            address,
            protocols: vec![NetworkProtocol::default()].into_boxed_slice(),
            security: SecurityConfig::default(),
            connection: ConnectionConfig::default(),
            firewall: None,
            xdp: None,
            trusted_proxies: None,
            permissions: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionConfig {
    pub max_connections: Option<u32>,
    pub max_request_size: Option<ByteSize>,
    pub max_header_size: Option<ByteSize>,

    pub idle_timeout: Option<Duration>,
    pub keepalive_timeout: Option<Duration>,
    pub header_timeout: Option<Duration>,
}

// ============================================================================
// UPSTREAM
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq, Copy)]
pub struct UpstreamId(pub usize);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamAddress {
    Tcp(SocketAddr),
    Host(HostAddr),

    #[cfg(unix)] // only available in unix systems
    Uds(String),
}

impl From<NetworkTransport> for UpstreamAddress {
    fn from(value: NetworkTransport) -> Self {
        match value {
            NetworkTransport::Tcp(addr) => Self::Tcp(addr),
            NetworkTransport::Host(host) => Self::Host(host),

            #[cfg(unix)]
            NetworkTransport::Uds(path) => Self::Uds(path),
        }
    }
}

impl std::fmt::Display for UpstreamAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            Self::Host(host) => write!(f, "{host}"),
            #[cfg(unix)]
            Self::Uds(path) => write!(f, "unix:{path}"),
        }
    }
}

impl TryFrom<&str> for UpstreamAddress {
    type Error = String;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Ok(UpstreamAddress::from(NetworkTransport::from_str(value)?))
    }
}

#[derive(Debug, Clone)]
pub struct UpstreamConfig {
    pub id: UpstreamId,
    pub name: ImmerStr,
    pub servers: Box<[UpstreamServer]>,
    pub tls: Option<Arc<UpstreamTlsConfig>>,
    pub balance_strategy: BalanceStrategy,
    pub health_check: Option<HealthCheckConfig>, // Onlly when server list is greather than 1
    pub circuit_breaker: Option<CircuitBreakerConfig>, // Promoted from planned
    pub discovery: Option<DiscoveryConfig>,
}

#[derive(Debug, Clone)]
pub struct UpstreamServer {
    pub address: UpstreamAddress,
    pub protocol: NetworkProtocol,
    pub weight: u32,
}

impl UpstreamServer {
    pub fn new(address: UpstreamAddress) -> Self {
        Self { address, protocol: NetworkProtocol::default(), weight: 1 }
    }
}

/// TLS towards the servers of an upstream (`tls { ... }`).
#[derive(Clone)]
pub struct UpstreamTlsConfig {
    /// Name sent in SNI and verified against the certificate; `None` uses the host of each
    /// server address.
    pub sni: Option<String>,
    /// Verify the certificate chain and the name of the server.
    pub verify: bool,
    /// Trusted CA instead of the system store.
    pub ca: Option<Arc<pingora::protocols::tls::CaType>>,
    /// Client certificate and key presented to the servers (mTLS).
    pub client_cert_key: Option<Arc<pingora::utils::tls::CertKey>>,
    pub min_version: TlsVersion,
    /// The CA, certificate and key files, to notice when they change on disk.
    pub files: Box<[String]>,
    pub fingerprint: u64,
}

impl UpstreamTlsConfig {
    /// Fingerprint of the files as they are on disk now, `None` when one cannot be read.
    pub fn current_fingerprint(&self) -> Option<u64> {
        let contents = self.files.iter().map(std::fs::read).collect::<Result<Vec<_>, _>>().ok()?;
        Some(contents_fingerprint(contents.iter().map(Vec::as_slice)))
    }
}

impl PartialEq for UpstreamTlsConfig {
    fn eq(&self, other: &Self) -> bool {
        self.sni == other.sni
            && self.verify == other.verify
            && self.min_version == other.min_version
            && self.files == other.files
            && self.fingerprint == other.fingerprint
    }
}

impl std::fmt::Debug for UpstreamTlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UpstreamTlsConfig")
            .field("sni", &self.sni)
            .field("verify", &self.verify)
            .field("min_version", &self.min_version)
            .field("files", &self.files)
            .finish()
    }
}

/// Health check configuration for upstream servers (path, interval, thresholds).
#[derive(Debug, Clone)]
pub struct HealthCheckConfig {
    /// HTTP path probed with `GET`; `None` means a TCP connect check.
    pub path: Option<String>,
    pub interval: Duration,
    pub timeout: Duration,
    pub unhealthy_threshold: u32,
    pub healthy_threshold: u32,
}

/// Passive ejection of failing servers of an upstream, and a limit of requests in flight.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CircuitBreakerConfig {
    /// Failures in a row that eject a server.
    pub consecutive_failures: u32,
    /// Upstream statuses counted as failures, besides connection errors and timeouts.
    pub failure_statuses: Box<[u16]>,
    /// First ejection; it doubles on each ejection up to `max_ejection_time`.
    pub ejection_time: Duration,
    pub max_ejection_time: Duration,
    /// Most servers of the upstream that may be ejected at once, in percent.
    pub max_ejection_percent: u32,
    /// Requests in flight per server; a server at the limit is not selected.
    pub max_requests: Option<u32>,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            consecutive_failures: 5,
            failure_statuses: Box::new([502, 503, 504]),
            ejection_time: Duration::from_secs(30),
            max_ejection_time: Duration::from_secs(300),
            max_ejection_percent: 50,
            max_requests: None,
        }
    }
}

impl CircuitBreakerConfig {
    pub fn is_failure_status(&self, status: u16) -> bool {
        self.failure_statuses.contains(&status)
    }
}

/// Source that keeps the server list of an upstream up to date. Only `Dns` is implemented;
/// the compiler rejects the others.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryDriver {
    /// Every A and AAAA record of `host`, each served on `port`.
    Dns {
        host: String,
        port: u16,
        nameserver: Option<String>,
    },
    Consul {
        endpoint: String,
        datacenter: Option<String>,
    },
    Etcd {
        endpoints: Box<[String]>,
    },
    Custom(ImmerStr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryConfig {
    pub driver: DiscoveryDriver,
    pub refresh_interval: Duration,
    pub security: Option<RegistrySecurityConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistrySecurityConfig {
    Mtls { cert: Box<[u8]>, key: Box<[u8]>, client_ca: Box<[u8]> },
    ApiKey { key: String, algo: String },
}

impl DiscoveryConfig {
    pub const DEFAULT_REFRESH_INTERVAL: Duration = Duration::from_secs(10);
}

// ============================================================================
// STATIC BACKEND
// ============================================================================

#[derive(Debug, Clone)]
pub enum StaticUpstream {
    Local(ophan_static::ServeConfig),
}

// ============================================================================
// BACKEND TARGET
// ============================================================================

#[derive(Debug, Clone)]
pub enum BackendTarget {
    Static(Arc<StaticUpstream>),
    Upstream(Arc<UpstreamConfig>),
}

impl BackendTarget {
    /// The upstream the route proxies to; `None` for static files.
    #[inline]
    pub fn upstream(&self) -> Option<&UpstreamConfig> {
        match self {
            Self::Upstream(upstream) => Some(upstream),
            Self::Static(_) => None,
        }
    }
}

// ============================================================================
// ROUTE
// ============================================================================

#[derive(Debug, Clone)]
pub struct RoutesConfig {
    pub path: String,
    pub hosts: Box<[String]>,
    pub methods: HttpMethodSet,
    pub protocols: RouteProtocols,
    pub backend: BackendTarget,

    // resolved policy configs
    pub auth: Option<Arc<AuthConfig>>,
    pub waf: Option<Arc<WafConfig>>,
    pub cors: Option<Arc<CorsConfig>>,
    pub limiter: Option<Arc<LimiterConfig>>,
    /// `None` uses the default helmet configuration.
    pub helmet: Option<HelmetConfig>,

    pub rewrite: Option<UriRewrite>,
    pub headers: Option<HeaderMutations>,
    pub timeouts: Option<RouteTimeouts>,
    pub streaming: Option<RouteStreaming>,
}

#[derive(Debug, Clone, Default)]
pub struct RouteTimeouts {
    pub connect: Option<Duration>,
    pub read: Option<Duration>,
    pub send: Option<Duration>,
    pub idle: Option<Duration>,
    pub total_connect: Option<Duration>,
    /// Read and write timeout of a WebSocket tunnel once upgraded, on both sides.
    pub tunnel: Option<Duration>,
}

#[derive(Debug, Clone, Copy)]
pub struct RouteStreaming {
    pub buffering: bool,
    pub chunked: bool,
}

/// Route header rules, one set per stage of the exchange.
#[derive(Debug, Clone, Default)]
pub struct HeaderMutations {
    /// `request_ingress`: the request as received, before the policies.
    pub request_ingress: HeaderOps,
    /// `request_upstream`: the request sent to the upstream.
    pub request_upstream: HeaderOps,
    /// `request_upstream` values with `{name}` references to the route parameters.
    pub request_upstream_templates: HeaderTemplates,
    /// `response_origin`: the upstream response, before the gateway adds its headers.
    pub response_origin: HeaderOps,
    /// `response_egress`: every response sent to the client, the gateway's own included.
    pub response_egress: HeaderOps,
}

#[derive(Debug, Clone, Default)]
pub struct HeaderTemplates {
    pub set: Box<[(HeaderName, ParamTemplate)]>,
    pub append: Box<[(HeaderName, ParamTemplate)]>,
}

impl HeaderTemplates {
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.append.is_empty()
    }
}

impl HeaderMutations {
    pub fn apply_request_ingress(&self, request: &mut pingora::http::RequestHeader) {
        let _ = self.request_ingress.apply(request);
    }

    /// `path` is the client request path and `params` the route parameters matched in it.
    pub fn apply_request_upstream(
        &self,
        request: &mut pingora::http::RequestHeader,
        path: &str,
        params: &ParamSpans,
    ) -> pingora::Result<()> {
        let ops = &self.request_upstream;
        let templates = &self.request_upstream_templates;
        let rendered = |template: &ParamTemplate| HeaderValue::from_str(&template.render(path, params)).ok();

        for name in ops.remove.iter() {
            request.remove_header(name);
        }
        for (name, value) in ops.set.iter() {
            request.insert_header(name.clone(), value.clone())?;
        }
        for (name, template) in templates.set.iter() {
            if let Some(value) = rendered(template) {
                request.insert_header(name.clone(), value)?;
            }
        }
        for (name, value) in ops.append.iter() {
            request.append_header(name.clone(), value.clone())?;
        }
        for (name, template) in templates.append.iter() {
            if let Some(value) = rendered(template) {
                request.append_header(name.clone(), value)?;
            }
        }
        Ok(())
    }

    pub fn uses_params(&self) -> bool {
        !self.request_upstream_templates.is_empty()
    }

    pub fn apply_response_origin(&self, response: &mut pingora::http::ResponseHeader) -> pingora::Result<()> {
        self.response_origin.apply(response)
    }

    pub fn apply_response_egress(&self, response: &mut pingora::http::ResponseHeader) {
        let _ = self.response_egress.apply(response);
    }

    pub fn is_empty(&self) -> bool {
        self.request_ingress.is_empty()
            && self.request_upstream.is_empty()
            && self.request_upstream_templates.is_empty()
            && self.response_origin.is_empty()
            && self.response_egress.is_empty()
    }
}

/// Header changes applied in order: `remove`, then `set` (replaces every value of the
/// header), then `append` (adds a value, keeping the ones already there).
#[derive(Debug, Clone, Default)]
pub struct HeaderOps {
    pub remove: Box<[HeaderName]>,
    pub set: Box<[(HeaderName, HeaderValue)]>,
    pub append: Box<[(HeaderName, HeaderValue)]>,
}

impl HeaderOps {
    pub fn is_empty(&self) -> bool {
        self.remove.is_empty() && self.set.is_empty() && self.append.is_empty()
    }

    fn apply(&self, target: &mut impl HeaderTarget) -> pingora::Result<()> {
        for name in self.remove.iter() {
            target.remove(name);
        }
        for (name, value) in self.set.iter() {
            target.set(name, value)?;
        }
        for (name, value) in self.append.iter() {
            target.append(name, value)?;
        }
        Ok(())
    }
}

trait HeaderTarget {
    fn remove(&mut self, name: &HeaderName);
    fn set(&mut self, name: &HeaderName, value: &HeaderValue) -> pingora::Result<()>;
    fn append(&mut self, name: &HeaderName, value: &HeaderValue) -> pingora::Result<()>;
}

impl HeaderTarget for pingora::http::RequestHeader {
    fn remove(&mut self, name: &HeaderName) {
        self.remove_header(name);
    }

    fn set(&mut self, name: &HeaderName, value: &HeaderValue) -> pingora::Result<()> {
        self.insert_header(name.clone(), value.clone())
    }

    fn append(&mut self, name: &HeaderName, value: &HeaderValue) -> pingora::Result<()> {
        self.append_header(name.clone(), value.clone()).map(|_| ())
    }
}

impl HeaderTarget for pingora::http::ResponseHeader {
    fn remove(&mut self, name: &HeaderName) {
        self.remove_header(name);
    }

    fn set(&mut self, name: &HeaderName, value: &HeaderValue) -> pingora::Result<()> {
        self.insert_header(name.clone(), value.clone())
    }

    fn append(&mut self, name: &HeaderName, value: &HeaderValue) -> pingora::Result<()> {
        self.append_header(name.clone(), value.clone()).map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_ops_remove_then_set_then_append() {
        let header = |name: &'static str, value: &'static str| (HeaderName::from_static(name), HeaderValue::from_static(value));
        let mutations = HeaderMutations {
            response_egress: HeaderOps {
                remove: Box::new([HeaderName::from_static("server")]),
                set: Box::new([header("cache-control", "no-store")]),
                append: Box::new([header("vary", "Origin"), header("cache-control", "private")]),
            },
            ..Default::default()
        };

        let mut response = pingora::http::ResponseHeader::build(200, None).unwrap();
        response.append_header("Server", "upstream").unwrap();
        response.append_header("Cache-Control", "max-age=60").unwrap();
        response.append_header("Cache-Control", "public").unwrap();
        response.append_header("Vary", "Accept").unwrap();

        mutations.apply_response_egress(&mut response);

        let values =
            |name: &str| response.headers.get_all(name).iter().map(|v| v.to_str().unwrap().to_owned()).collect::<Vec<_>>();
        assert!(values("server").is_empty());
        assert_eq!(
            values("cache-control"),
            ["no-store", "private"],
            "set replaces every value, append adds one"
        );
        assert_eq!(values("vary"), ["Accept", "Origin"], "append keeps the values already there");
    }

    // ---------------------------------------------------------------------------
    // NetworkTransport
    // ---------------------------------------------------------------------------

    #[test]
    fn test_transport_short_port() {
        let t = NetworkTransport::try_from(":8080").unwrap();
        assert_eq!(
            t,
            NetworkTransport::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 8080))
        );
    }

    #[test]
    fn test_transport_ip_port() {
        let t = NetworkTransport::try_from("127.0.0.1:9090").unwrap();
        assert_eq!(
            t,
            NetworkTransport::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 9090))
        );
    }

    #[test]
    fn test_transport_raw_ip_default_port() {
        let t = NetworkTransport::try_from("192.168.1.1").unwrap();
        assert_eq!(
            t,
            NetworkTransport::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 80))
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_transport_uds() {
        let t = NetworkTransport::try_from("unix:/tmp/foo.sock").unwrap();
        assert_eq!(t, NetworkTransport::Uds("/tmp/foo.sock".into()));
    }

    #[cfg(not(unix))]
    #[test]
    fn test_transport_uds_not_supported() {
        let err = NetworkTransport::try_from("unix:/tmp/foo.sock").unwrap_err();
        assert!(err.contains("not supported"));
    }

    #[test]
    fn test_transport_host() {
        let t = NetworkTransport::try_from("example.com:443").unwrap();
        assert_eq!(t, NetworkTransport::Host("example.com:443".parse::<HostAddr>().unwrap()));
    }

    #[test]
    fn test_transport_port_zero_rejected() {
        let err = NetworkTransport::try_from(":0").unwrap_err();
        assert!(err.contains("port 0"));
    }

    #[test]
    fn test_transport_empty_rejected() {
        let err = NetworkTransport::try_from("").unwrap_err();
        assert!(err.contains("cannot be empty"));
    }

    #[test]
    fn test_transport_invalid_port() {
        let err = NetworkTransport::try_from(":abc").unwrap_err();
        assert!(err.contains("invalid port"));
    }

    #[test]
    fn test_transport_empty_uds_path() {
        let long = format!("unix:/{}", "a".repeat(UDS_PATH_MAX));
        assert!(NetworkTransport::try_from(long.as_str()).unwrap_err().contains("shorter than"));

        let err = NetworkTransport::try_from("unix:").unwrap_err();
        assert!(err.contains("invalid unix domain socket path"));
    }

    // ---------------------------------------------------------------------------
    // ListenerAddress
    // ---------------------------------------------------------------------------

    #[test]
    fn test_listener_address_from_tcp() {
        let nt = NetworkTransport::try_from("0.0.0.0:443").unwrap();
        let addr = ListenerAddress::try_from(nt).unwrap();
        assert_eq!(
            addr,
            ListenerAddress::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 443))
        );
    }

    #[test]
    fn test_listener_address_rejects_hostname() {
        let nt = NetworkTransport::try_from("example.com:80").unwrap();
        let err = ListenerAddress::try_from(nt).unwrap_err();
        assert!(err.contains("hostname"));
    }

    #[cfg(unix)]
    #[test]
    fn test_listener_address_from_uds() {
        let nt = NetworkTransport::try_from("unix:/run/ophan.sock").unwrap();
        let addr = ListenerAddress::try_from(nt).unwrap();
        assert_eq!(addr, ListenerAddress::Uds("/run/ophan.sock".into()));
    }

    #[test]
    fn test_listener_address_from_str_tcp() {
        let addr = ListenerAddress::try_from("127.0.0.1:3000").unwrap();
        assert_eq!(
            addr,
            ListenerAddress::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)), 3000))
        );
    }

    // ---------------------------------------------------------------------------
    // NetworkProtocol
    // ---------------------------------------------------------------------------

    #[test]
    fn test_protocol_http1() {
        let p = NetworkProtocol::try_from("http1").unwrap();
        assert_eq!(p, NetworkProtocol::Http1 { allow_websocket_upgrade: false });
    }

    #[test]
    fn test_protocol_h1() {
        let p = NetworkProtocol::try_from("h1").unwrap();
        assert_eq!(p, NetworkProtocol::Http1 { allow_websocket_upgrade: false });
    }

    #[test]
    fn test_protocol_websocket() {
        let p = NetworkProtocol::try_from("websocket").unwrap();
        assert_eq!(p, NetworkProtocol::Http1 { allow_websocket_upgrade: true });
    }

    #[test]
    fn test_protocol_ws() {
        let p = NetworkProtocol::try_from("ws").unwrap();
        assert_eq!(p, NetworkProtocol::Http1 { allow_websocket_upgrade: true });
    }

    #[test]
    fn test_protocol_http2() {
        let p = NetworkProtocol::try_from("http2").unwrap();
        assert_eq!(p, NetworkProtocol::Http2 { mode: Http2Mode::Standard });
    }

    #[test]
    fn test_protocol_h2() {
        let p = NetworkProtocol::try_from("h2").unwrap();
        assert_eq!(p, NetworkProtocol::Http2 { mode: Http2Mode::Standard });
    }

    #[test]
    fn test_protocol_grpc() {
        let p = NetworkProtocol::try_from("grpc").unwrap();
        assert_eq!(p, NetworkProtocol::Http2 { mode: Http2Mode::Grpc });
    }

    #[test]
    fn test_protocol_invalid() {
        let err = NetworkProtocol::try_from("quic").unwrap_err();
        assert!(err.contains("invalid protocol"));
    }

    // ---------------------------------------------------------------------------
    // UpstreamAddress
    // ---------------------------------------------------------------------------

    #[test]
    fn test_upstream_address_tcp() {
        let ua = UpstreamAddress::try_from("10.0.0.1:3000").unwrap();
        assert_eq!(
            ua,
            UpstreamAddress::Tcp(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 3000))
        );
    }

    #[test]
    fn test_upstream_address_host() {
        let ua = UpstreamAddress::try_from("upstream.example.com:8080").unwrap();
        assert_eq!(
            ua,
            UpstreamAddress::Host("upstream.example.com:8080".parse::<HostAddr>().unwrap())
        );
    }

    #[cfg(unix)]
    #[test]
    fn test_upstream_address_uds() {
        let ua = UpstreamAddress::try_from("unix:/var/run/upstream.sock").unwrap();
        assert_eq!(ua, UpstreamAddress::Uds("/var/run/upstream.sock".into()));
    }

    // ---------------------------------------------------------------------------
    // Defaults
    // ---------------------------------------------------------------------------

    #[test]
    fn test_network_protocol_default() {
        let p = NetworkProtocol::default();
        assert_eq!(p, NetworkProtocol::Http1 { allow_websocket_upgrade: false });
    }

    #[test]
    fn test_security_config_default() {
        assert_eq!(SecurityConfig::default(), SecurityConfig::Plaintext);
    }

    #[test]
    fn test_balance_strategy_default() {
        assert_eq!(BalanceStrategy::default(), BalanceStrategy::RoundRobin);
    }

    #[test]
    fn test_tls_version_default() {
        assert_eq!(TlsVersion::default(), TlsVersion::Tls12);
    }

    // ---------------------------------------------------------------------------
    // Route protocols
    // ---------------------------------------------------------------------------

    fn route_protocols(names: &[&str]) -> RouteProtocols {
        let protocols: Vec<NetworkProtocol> = names.iter().map(|n| n.parse().unwrap()).collect();
        RouteProtocols::new(&protocols)
    }

    #[test]
    fn test_route_protocols_empty_accepts_everything_but_websocket() {
        let any = route_protocols(&[]);
        assert!(any.is_any());
        for p in [RequestProtocol::Http1, RequestProtocol::Http2, RequestProtocol::Grpc] {
            assert!(any.accepts(p));
        }
        assert!(!any.accepts(RequestProtocol::WebSocket));
    }

    #[test]
    fn test_route_protocols_accept_only_listed() {
        let ws = route_protocols(&["websocket"]);
        assert!(ws.accepts(RequestProtocol::WebSocket));
        assert!(!ws.accepts(RequestProtocol::Http1));
        assert!(!ws.accepts(RequestProtocol::Grpc));

        let grpc = route_protocols(&["grpc"]);
        assert!(grpc.is_grpc_only());
        assert!(!grpc.accepts(RequestProtocol::Http2));
        assert!(!route_protocols(&["grpc", "http2"]).is_grpc_only());
    }
}
