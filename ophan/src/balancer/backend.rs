use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwapOption;
use flatkit::net::HostAddr;
use http::HeaderValue;
use pingora::protocols::TcpKeepalive;
use pingora::upstreams::peer::{ALPN, HttpPeer};

use crate::balancer::circuit::CircuitState;
use crate::config::{NetworkProtocol, UpstreamAddress, UpstreamTlsConfig};

/// How long a resolved host backend address is reused before resolving again.
const DNS_TTL: Duration = Duration::from_secs(30);
/// How long a failed resolution keeps any previous address in service before trying again,
/// so a failing DNS does not add a blocking lookup to every request.
const DNS_NEGATIVE_TTL: Duration = Duration::from_secs(5);
const DNS_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BackendAddr {
    Tcp(SocketAddr),
    Host(HostAddr),
    #[cfg(unix)]
    Uds(Arc<PathBuf>),
}

/// Identifies the current worker thread in the upstream connection pool key.
fn worker_group_key() -> u64 {
    thread_local! {
        static GROUP_KEY: u64 = {
            let mut hasher = DefaultHasher::new();
            std::thread::current().id().hash(&mut hasher);
            hasher.finish()
        };
    }
    GROUP_KEY.with(|key| *key)
}

// Backend reprents a Server Backend, like clusters
#[allow(unused)] // for future use with dinamic routing
#[derive(Debug)]
pub struct Backend {
    pub addr: BackendAddr,
    pub protocol: NetworkProtocol,
    pub host_addr: Option<HostAddr>,
    /// TLS towards this server, from the `tls` block of its upstream.
    pub tls: Option<Arc<UpstreamTlsConfig>>,

    stats: BackendStats,

    weight: AtomicU32,
    healthy: AtomicBool,
    pub circuit: CircuitState,
    check_successes: AtomicU32,
    check_failures: AtomicU32,

    /// Route-independent peer settings, cloned per request. Host backends expire it so
    /// DNS changes are picked up.
    pub peer_template: ArcSwapOption<PeerTemplate>,
    /// `Host` header for host backends, with the port when it is not the scheme default.
    pub host_header: Option<HeaderValue>,
    /// SNI and verified name when the upstream `tls` block sets none and the address is an IP,
    /// such as the DNS name a discovered server was found under.
    pub server_name: Option<String>,
}

#[derive(Debug)]
pub struct PeerTemplate {
    pub peer: HttpPeer,
    pub expires_at: Option<Instant>,
}

impl From<&UpstreamAddress> for BackendAddr {
    fn from(value: &UpstreamAddress) -> Self {
        match value {
            UpstreamAddress::Tcp(addr) => Self::Tcp(*addr),
            UpstreamAddress::Host(addr) => Self::Host(addr.to_owned()),
            #[cfg(unix)]
            UpstreamAddress::Uds(path) => Self::Uds(Arc::new(PathBuf::from(path))),
        }
    }
}

impl std::fmt::Display for BackendAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            Self::Host(addr) => write!(f, "{}:{}", addr.host(), addr.into_parts().1),
            #[cfg(unix)]
            Self::Uds(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

#[derive(Debug, Default)]
#[repr(align(64))]
struct BackendStats {
    active_conns: AtomicUsize,
    total_requests: AtomicU64,
    failed_requests: AtomicU64,
}

impl Backend {
    pub fn new(addr: BackendAddr, weight: u32) -> Self {
        Self {
            addr,
            protocol: NetworkProtocol::default(),
            tls: None,
            stats: BackendStats::default(),
            weight: AtomicU32::new(weight),
            healthy: AtomicBool::new(true),
            circuit: CircuitState::default(),
            check_successes: AtomicU32::new(0),
            check_failures: AtomicU32::new(0),
            host_addr: None,
            peer_template: ArcSwapOption::empty(),
            host_header: None,
            server_name: None,
        }
    }

    pub fn from_tcp(addr: SocketAddr, weight: u32) -> Self {
        Self::new(BackendAddr::Tcp(addr), weight)
    }

    pub fn from_host(addr: &HostAddr, weight: u32) -> Self {
        let mut backend = Self::new(BackendAddr::Host(addr.to_owned()), weight);
        backend.host_addr = Some(addr.to_owned());

        let (host, port) = addr.into_parts();
        let default_port = if addr.is_https() { 443 } else { 80 };
        backend.host_header = match port == default_port {
            true => HeaderValue::from_str(host).ok(),
            false => HeaderValue::from_str(&format!("{host}:{port}")).ok(),
        };

        backend
    }

    #[cfg(unix)]
    pub fn from_uds(path: PathBuf, weight: u32) -> Self {
        Self::new(BackendAddr::Uds(Arc::new(path)), weight)
    }

    pub fn set_protocol(&mut self, protocol: NetworkProtocol) {
        self.protocol = protocol
    }

    pub fn set_tls(&mut self, tls: Option<Arc<UpstreamTlsConfig>>) {
        self.tls = tls
    }
}

impl Backend {
    /// Returns the peer to connect to. Its idle connections are reused only by the worker
    /// thread that opened them.
    pub async fn peer(&self) -> pingora::Result<HttpPeer> {
        let mut peer = self.template_peer().await?;
        peer.group_key = worker_group_key();
        Ok(peer)
    }

    /// Returns the cached peer template, rebuilding it when it expired.
    async fn template_peer(&self) -> pingora::Result<HttpPeer> {
        let cached = self.peer_template.load_full();

        if let Some(template) = cached.as_ref()
            && template.expires_at.is_none_or(|at| at > Instant::now())
        {
            return Ok(template.peer.clone());
        }

        let (resolved, expires_at) = match &self.addr {
            BackendAddr::Host(host) => {
                let (name, port) = host.into_parts();
                let query = format!("{name}:{port}");
                let lookup = tokio::task::spawn_blocking(move || query.to_socket_addrs().map(|mut addrs| addrs.next()));

                match tokio::time::timeout(DNS_TIMEOUT, lookup).await {
                    Ok(Ok(Ok(Some(addr)))) => (Some(addr), Some(Instant::now() + DNS_TTL)),
                    result => {
                        // Keep serving with the last known address while DNS is failing,
                        // and negative-cache the failure so requests do not retry the
                        // lookup until the address goes stale again.
                        if let Some(template) = cached.as_ref() {
                            tracing::warn!("failed to resolve upstream '{}', using the last address: {result:?}", name);

                            let degraded = Arc::new(PeerTemplate {
                                peer: template.peer.clone(),
                                expires_at: Some(Instant::now() + DNS_NEGATIVE_TTL),
                            });
                            self.peer_template.store(Some(degraded));

                            return Ok(template.peer.clone());
                        }

                        return Err(pingora::Error::explain(
                            pingora::ErrorType::ConnectNoRoute,
                            format!("failed to resolve upstream '{name}'"),
                        ));
                    },
                }
            },
            _ => (None, None),
        };

        let template = Arc::new(PeerTemplate { peer: self.build_peer(resolved)?, expires_at });
        self.peer_template.store(Some(Arc::clone(&template)));

        Ok(template.peer.clone())
    }

    /// Route-independent peer settings. `resolved` is the address of a host backend.
    fn build_peer(&self, resolved: Option<SocketAddr>) -> pingora::Result<HttpPeer> {
        let host = match &self.addr {
            BackendAddr::Host(host) => Some(host),
            _ => None,
        };
        let tls = self.tls.is_some() || host.is_some_and(HostAddr::is_https);
        let sni = match (self.tls.as_ref().and_then(|t| t.sni.as_deref()), host) {
            (Some(sni), _) => sni.to_string(),
            (None, Some(host)) if tls => host.sni_name().to_string(),
            (None, None) if tls => self.server_name.clone().unwrap_or_default(),
            _ => String::new(),
        };

        let mut peer = match (&self.addr, resolved) {
            (BackendAddr::Tcp(addr), _) => HttpPeer::new(addr, tls, sni),
            (BackendAddr::Host(_), Some(addr)) => HttpPeer::new(addr, tls, sni),
            (BackendAddr::Host(host), None) => {
                return Err(pingora::Error::explain(
                    pingora::ErrorType::ConnectNoRoute,
                    format!("upstream '{}' is not resolved", host.host()),
                ));
            },
            #[cfg(unix)]
            (BackendAddr::Uds(path), _) => HttpPeer::new_uds(&path.to_string_lossy(), tls, sni)?,
        };

        if let Some(config) = &self.tls {
            peer.options.verify_cert = config.verify;
            peer.options.verify_hostname = config.verify;
            peer.options.ca = config.ca.clone();
            peer.options.use_system_certs = config.ca.is_none();
            peer.client_cert_key = config.client_cert_key.clone();
            peer.options.s2n_security_policy = pingora::tls::S2NPolicy::from_version(config.min_version.to_s2n_policy()).ok();
        }

        if tls {
            // A failed handshake is reported at once instead of after the s2n blinding delay
            // (10 to 30 s), which only protects servers from timing side channels.
            peer.options.max_blinding_delay = Some(0);
        }

        peer.options.connection_timeout = Some(Duration::from_secs(3));
        peer.options.total_connection_timeout = Some(Duration::from_secs(5));
        peer.options.read_timeout = Some(Duration::from_secs(30));
        peer.options.write_timeout = Some(Duration::from_secs(30));
        peer.options.idle_timeout = Some(Duration::from_secs(15));

        peer.options.alpn = ALPN::H1;

        peer.options.tcp_keepalive = Some(TcpKeepalive {
            idle: Duration::from_secs(60),
            interval: Duration::from_secs(10),
            count: 3,
            #[cfg(target_os = "linux")]
            user_timeout: Duration::from_secs(0),
        });

        if self.protocol.is_http2() || self.protocol.is_grpc() {
            peer.options.alpn = ALPN::H2;
            peer.options.max_h2_streams = 256;
            peer.options.h2_ping_interval = Some(Duration::from_secs(30));
        } else if tls && !self.protocol.allow_websocket_upgrade() {
            peer.options.alpn = ALPN::H2H1;
            peer.options.h2_ping_interval = Some(Duration::from_secs(30));
        }

        if self.protocol.allow_websocket_upgrade() {
            // For WebSocket upgrade, we must use HTTP/1.1 to support the Upgrade header.
            peer.options.alpn = ALPN::H1;

            peer.options.read_timeout = Some(Duration::from_secs(86400)); // 24h
            peer.options.write_timeout = Some(Duration::from_secs(86400));
            peer.options.idle_timeout = Some(Duration::from_secs(15));
        }

        Ok(peer)
    }
}

impl Backend {
    pub fn weight(&self) -> u32 {
        self.weight.load(Ordering::Relaxed)
    }

    pub fn set_weight(&self, weight: u32) {
        self.weight.store(weight, Ordering::Relaxed);
    }

    pub fn is_healthy(&self) -> bool {
        self.healthy.load(Ordering::Relaxed)
    }

    pub fn set_healthy(&self, status: bool) {
        let prev = self.healthy.load(Ordering::Relaxed);
        if prev != status {
            self.healthy.store(status, Ordering::Relaxed);
        }
    }

    /// Applies an active health check result. The backend only changes state after
    /// `healthy_threshold` consecutive successes or `unhealthy_threshold` consecutive failures.
    pub fn report_check(&self, ok: bool, healthy_threshold: u32, unhealthy_threshold: u32) {
        if ok {
            self.check_failures.store(0, Ordering::Relaxed);
            let streak = self.check_successes.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if streak >= healthy_threshold.max(1) {
                self.set_healthy(true);
            }
        } else {
            self.check_successes.store(0, Ordering::Relaxed);
            let streak = self.check_failures.fetch_add(1, Ordering::Relaxed).saturating_add(1);
            if streak >= unhealthy_threshold.max(1) {
                self.set_healthy(false);
            }
        }
    }

    pub fn active_conns(&self) -> usize {
        self.stats.active_conns.load(Ordering::Relaxed)
    }

    pub fn acquire(&self) {
        self.stats.active_conns.fetch_add(1, Ordering::Relaxed);
    }

    pub fn release(&self) {
        let old = self.stats.active_conns.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(old > 0);
    }

    pub fn total_requests(&self) -> u64 {
        self.stats.total_requests.load(Ordering::Relaxed)
    }

    pub fn failed_requests(&self) -> u64 {
        self.stats.failed_requests.load(Ordering::Relaxed)
    }

    pub fn record_request(&self) {
        self.stats.total_requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_failure(&self) {
        self.stats.failed_requests.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_group_key_is_stable_in_a_thread_and_differs_between_threads() {
        let here = worker_group_key();
        assert_eq!(here, worker_group_key());

        let other = std::thread::spawn(worker_group_key).join().unwrap();
        assert_ne!(here, other);
    }
}
