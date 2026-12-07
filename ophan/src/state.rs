use ahash::{AHashMap, AHashSet};
use arc_swap::ArcSwap;
use flatkit::str::ImmerStr;
use ophan_net::http::{HttpMethod, HttpMethodSet};
use ophan_router::Router;
use ophan_sec::l7::WafConfig;
#[cfg(unix)]
use std::path::PathBuf;
use std::sync::Arc;

use crate::balancer::{Backend, BackendAddr, Discovery, LoadBalancer, Upstream};
use crate::gateway::listener::ListenerTable;
use crate::metrics::{CONFIG_RELOADS, RouteMetrics};

use crate::config::{
    BackendTarget, GatewayConfig, HeaderMutations, ListenerConfig, OphanConfig, RouteProtocols, RouteStreaming, RouteTimeouts,
    RoutesConfig, SecurityConfig, UpstreamAddress, load_config,
};

use crate::middlewares::auth::AuthConfig;
use crate::middlewares::cors::CorsConfig;
use crate::middlewares::helmet::HelmetConfig;
use crate::middlewares::limiter::LimiterConfig;
use crate::middlewares::rewrites::UriRewrite;
use crate::sys::xdp::XdpFirewalls;

/// Result of a config reload attempt.
pub enum ReloadOutcome {
    /// No files changed, nothing to do.
    NoChange,
    /// Non-listener config was hot-swapped; new requests use the updated config.
    Swapped,
    /// Listeners changed — requires a full graceful upgrade via pingora.
    NeedsUpgrade(&'static str),
}

pub struct HttpRoute {
    /// Path pattern of the route, as configured.
    pub path: Box<str>,
    pub backend: BackendTarget,
    pub methods: HttpMethodSet,
    pub protocols: RouteProtocols,
    pub rewrite: Option<UriRewrite>,
    /// Whether the rewrite or the upstream headers use the route parameters, so their values
    /// are kept for the request.
    pub uses_params: bool,

    pub auth_policy: Option<Arc<AuthConfig>>,
    pub waf_policy: Option<Arc<WafConfig>>,
    pub cors_policy: Option<Arc<CorsConfig>>,
    pub limiter_policy: Option<Arc<LimiterConfig>>,
    pub helmet_policy: Option<HelmetConfig>,

    pub timeouts: Option<RouteTimeouts>,
    pub streaming: Option<RouteStreaming>,
    pub headers: Option<HeaderMutations>,

    pub metrics: RouteMetrics,
}

pub struct AppContext {
    pub router: Router<Arc<HttpRoute>>,
    /// Rebuilt with the rest of the context, so upstream ids always match the routes.
    pub load_balancer: LoadBalancer,
    pub listeners: ListenerTable,
}

impl AppContext {
    /// `previous` is the context being replaced on a reload; unchanged backends are
    /// carried over so their health and in-flight counters survive.
    pub fn build(config: &GatewayConfig, previous: Option<&AppContext>) -> Result<Self, String> {
        let mut router = Router::with_capacity(config.routes.len());

        // Paths whose OPTIONS requests already go to a route: one listing OPTIONS, or the first
        // route with CORS. Routes of one path that differ by method share a single preflight route.
        let mut options_routed: AHashSet<(String, String)> = config
            .routes
            .iter()
            .filter(|route| route.methods.contains_http(HttpMethod::OPTIONS))
            .flat_map(Self::route_keys)
            .collect();

        for route in &config.routes {
            let rewrite_rules = route.rewrite.clone();
            let uses_params = rewrite_rules.as_ref().is_some_and(UriRewrite::uses_params)
                || route.headers.as_ref().is_some_and(HeaderMutations::uses_params);

            let compiled = Arc::new(HttpRoute {
                path: route.path.as_str().into(),
                backend: match &route.backend {
                    BackendTarget::Static(s) => BackendTarget::Static(Arc::clone(s)),
                    BackendTarget::Upstream(u) => BackendTarget::Upstream(Arc::clone(u)),
                },
                methods: route.methods.clone(),
                protocols: route.protocols,
                rewrite: rewrite_rules,
                uses_params,
                auth_policy: route.auth.clone(),
                waf_policy: route.waf.clone(),
                cors_policy: route.cors.clone(),
                limiter_policy: route.limiter.clone(),
                helmet_policy: Some(route.helmet.unwrap_or_default()),
                timeouts: route.timeouts.clone(),
                streaming: route.streaming,
                headers: route.headers.clone(),
                metrics: RouteMetrics::new(&config.name, &route.path),
            });

            let hosts = route.hosts.iter().map(|h| h.as_str()).collect::<Vec<_>>();

            // CORS preflights use OPTIONS; the CORS policy answers them and rejects other OPTIONS.
            let mut methods = route.methods.clone();
            if route.cors.is_some() && !methods.is_empty() {
                let keys = Self::route_keys(route);
                if keys.iter().all(|key| !options_routed.contains(key)) {
                    methods.add_standard(HttpMethod::OPTIONS);
                    options_routed.extend(keys);
                }
            }

            router.add_route(&route.path, methods, hosts, compiled).map_err(|e| e.to_string())?;
        }

        Ok(Self {
            router,
            load_balancer: Self::build_load_balancer(config, previous.map(|p| &p.load_balancer)),
            listeners: ListenerTable::from_config(&config.listeners),
        })
    }

    /// `(host, path)` pairs a route serves.
    fn route_keys(route: &Arc<RoutesConfig>) -> Vec<(String, String)> {
        let path = route.path.trim_end_matches('/').to_string();

        route.hosts.iter().map(|host| (host.to_ascii_lowercase(), path.clone())).collect()
    }

    /// Builds the balancer of a gateway. `previous` is the balancer being replaced on a reload;
    /// unchanged backends are carried over so their health and in-flight counters survive.
    fn build_load_balancer(config: &GatewayConfig, previous: Option<&LoadBalancer>) -> LoadBalancer {
        let previous = previous.map(|lb| lb.upstreams());
        let gateway = config.name.as_str();

        let upstreams = config
            .upstreams
            .iter()
            .map(|up| {
                let old_upstream = previous.as_ref().and_then(|ups| ups.iter().find(|old| old.name == up.name));
                let old_backends = old_upstream.map(|old| old.servers.load_full());

                if let Some(config) = &up.discovery {
                    let discovery = Arc::new(Discovery::new(
                        config.clone(),
                        Default::default(),
                        up.tls.clone(),
                        gateway,
                        &up.name,
                    ));

                    let previous = old_upstream.and_then(|old| old.discovery.as_ref()).filter(|old| old.same_source(&discovery));
                    if let Some(previous) = previous {
                        discovery.carry_over(previous);
                    }
                    let carried = previous.and(old_backends);

                    let backends = match carried {
                        Some(backends) => backends.as_ref().clone(),
                        None => discovery.initial_backends(&up.name),
                    };

                    let mut upstream = Upstream::new(up.id.0, up.name.clone(), backends, up.balance_strategy);
                    upstream.update_health_config(up.health_check.clone());
                    upstream.circuit = up.circuit_breaker.clone();
                    upstream.discovery = Some(discovery);
                    return upstream;
                }

                let backends = up
                    .servers
                    .iter()
                    .map(|server| {
                        let addr = BackendAddr::from(&server.address);

                        let reused = old_backends.as_ref().and_then(|olds| {
                            olds.iter().find(|b| b.addr == addr && b.protocol == server.protocol && b.tls == up.tls)
                        });

                        if let Some(backend) = reused {
                            backend.set_weight(server.weight);
                            return Arc::clone(backend);
                        }

                        let mut backend = match server.address {
                            UpstreamAddress::Tcp(addr) => Backend::from_tcp(addr, server.weight),
                            UpstreamAddress::Host(ref addr) => Backend::from_host(addr, server.weight),

                            #[cfg(unix)]
                            UpstreamAddress::Uds(ref addr) => Backend::from_uds(PathBuf::from(addr), server.weight),
                        };

                        backend.set_protocol(server.protocol.clone());
                        backend.set_tls(up.tls.clone());

                        Arc::new(backend)
                    })
                    .collect::<Vec<Arc<Backend>>>();

                let mut upstream = Upstream::new(up.id.0, up.name.clone(), backends, up.balance_strategy);
                upstream.update_health_config(up.health_check.clone());
                upstream.circuit = up.circuit_breaker.clone();
                upstream
            })
            .collect::<Vec<Upstream>>();

        LoadBalancer::new(upstreams)
    }
}

/// Shared application state holding the current config and derived context.
///
/// Both fields are atomic-swappable so readers see a consistent snapshot without locking.
pub struct AppState {
    pub config: ArcSwap<OphanConfig>,
    pub gateways: AHashMap<ImmerStr, Arc<ArcSwap<AppContext>>>,
    pub xdp: XdpFirewalls,
}

impl AppState {
    pub fn new(config: OphanConfig, gateways: AHashMap<ImmerStr, Arc<ArcSwap<AppContext>>>) -> Self {
        Self {
            config: ArcSwap::from_pointee(config),
            gateways,
            xdp: XdpFirewalls::default(),
        }
    }

    /// Re-parse config files and apply changes if safe.
    ///
    /// If parsing or validation fails the running config is left untouched.
    /// When only non-listener fields (routes, upstreams, policies) changed,
    /// the new config is swapped in atomically. Listener changes require
    /// a full upgrade because pingora does not support hot-removing listeners.
    pub fn reload(&self) -> ReloadOutcome {
        let outcome = self.reload_inner();

        let label = match outcome {
            ReloadOutcome::NoChange => "unchanged",
            ReloadOutcome::Swapped => "swapped",
            ReloadOutcome::NeedsUpgrade(_) => "upgrade",
        };
        CONFIG_RELOADS.with_label_values(&[label]).inc();

        outcome
    }

    fn reload_inner(&self) -> ReloadOutcome {
        let current = self.config.load();

        if !self.any_file_changed(&current) {
            // The TLS acceptors load their files once, a renewed certificate needs a new process.
            if tls_files_changed(&current) {
                return ReloadOutcome::NeedsUpgrade("TLS certificate files changed");
            }
            // Upstream TLS files are loaded with the backends, which a reload rebuilds.
            if !upstream_tls_files_changed(&current) {
                return ReloadOutcome::NoChange;
            }
        }

        let new_config = match load_config() {
            Ok(c) => c,
            Err(e) => {
                eprintln!("config reload failed to parse: {:#}", e);
                tracing::error!("config reload failed to parse: {:#}", e);

                return ReloadOutcome::NoChange;
            },
        };

        // Gateways added or removed require a full upgrade (pingora cannot hot-add services)
        if current.gateways.len() != new_config.gateways.len()
            || !current.gateways.keys().all(|k| new_config.gateways.contains_key(k))
        {
            return ReloadOutcome::NeedsUpgrade("gateways changed");
        }

        if self.listeners_changed(&current.listeners, &new_config.listeners) {
            return ReloadOutcome::NeedsUpgrade("listeners or their TLS files changed");
        }

        if current.master.admin != new_config.master.admin {
            return ReloadOutcome::NeedsUpgrade("the admin listener changed");
        }

        if current.master.log != new_config.master.log || current.master.tracing != new_config.master.tracing {
            return ReloadOutcome::NeedsUpgrade("log or tracing settings changed");
        }

        // Build all new contexts first (all-or-nothing: if any fails, swap nothing)
        let mut new_contexts = AHashMap::with_capacity(new_config.gateways.len());
        for (name, gw_config) in &new_config.gateways {
            let previous = self.gateways.get(name).map(|swap| swap.load_full());
            match AppContext::build(gw_config, previous.as_deref()) {
                Ok(ctx) => {
                    new_contexts.insert(name.clone(), Arc::new(ctx));
                },
                Err(e) => {
                    tracing::error!("config reload validation error for gateway '{}': {}", name, e);
                    eprintln!("config reload validation error for gateway '{}': {}", name, e);

                    return ReloadOutcome::NoChange;
                },
            }
        }

        // Atomic swap: update config, then each gateway context
        let new_config = Arc::new(new_config);
        self.config.store(Arc::clone(&new_config));

        for (name, ctx) in new_contexts {
            if let Some(swap) = self.gateways.get(&name) {
                swap.store(ctx);
            }
        }

        self.xdp.apply(&new_config);

        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default();
        crate::metrics::CONFIG_LAST_RELOAD.set(now.as_secs() as i64);

        ReloadOutcome::Swapped
    }

    fn any_file_changed(&self, config: &OphanConfig) -> bool {
        if config.master_tracker.as_ref().is_none_or(|t| t.has_changed().unwrap_or(false)) {
            return true;
        }

        config.gateway_trackers.values().any(|t| t.has_changed().unwrap_or(false))
    }

    /// Checks if listeners differ significantly.
    ///
    /// Compares network-level options (address, TLS, transport, unix socket
    /// permissions) to determine if listener updates require a socket reload,
    /// while ignoring metadata like names. `permissions` is included because it
    /// is applied only at bind time (`uds::set_perms`): a hot-reload swap cannot
    /// re-apply it, so a change must take the restart-required path instead of
    /// being reported as successfully applied while silently ignored.
    fn listeners_changed(&self, a: &[Arc<ListenerConfig>], b: &[Arc<ListenerConfig>]) -> bool {
        // Fail-fast detect remove or add new listeners
        if a.len() != b.len() {
            return true;
        }

        a.iter()
            .zip(b.iter())
            .any(|(a, b)| a.address != b.address || a.security != b.security || a.permissions != b.permissions)
    }
}

/// Whether a certificate, key or client CA file of a TLS listener changed since it was loaded.
fn tls_files_changed(config: &OphanConfig) -> bool {
    config.listeners.iter().any(|listener| match &listener.security {
        SecurityConfig::Tls { certs, .. } => certs.current_fingerprint() != Some(certs.fingerprint),
        SecurityConfig::Plaintext => false,
    })
}

/// Whether a CA, certificate or key file of an upstream `tls` block changed since it was loaded.
fn upstream_tls_files_changed(config: &OphanConfig) -> bool {
    config
        .upstreams
        .iter()
        .filter_map(|upstream| upstream.tls.as_deref())
        .any(|tls| tls.current_fingerprint() != Some(tls.fingerprint))
}
