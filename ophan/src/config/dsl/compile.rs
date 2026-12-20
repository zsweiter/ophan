use std::path::Path;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use ahash::AHashMap;
use ahash::HashMapExt;
use ahash::HashSetExt;
use ahash::{HashMap, HashSet};
use flatkit::matchers::{GlobPattern, PathMatcherSet};
use flatkit::net::IpNet;
use flatkit::str::ImmerStr;
use http::HeaderName;
use http::HeaderValue;
use ophan_auth::crypto::{Algorithm, HmacAlg};
use ophan_auth::{AuthConfig as InnerAuthConfig, AuthMode, DpopPolicy, JwtValidatorConfig, OAuthClientConfig};
use ophan_net::http::HttpMethodSet;
use ophan_net::tls::{ALPN, TlsVersion};
use ophan_sec::l7::CompiledWafRules;
use ophan_sec::l7::WafConfig;
use ophan_sec::l7::WafMode;
// use ophan_sec::config::{WafAction, WafCondition, WafConfig, WafMode, WafPhase, WafRule};
use ophan_sec::l4::{ListenerFirewall, XdpPortRules};
use ophan_sec::{OnUntrusted, RequiredHeader, TrustedProxies};
use ophan_static::FsFlags;

use crate::balancer::BalanceStrategy;
use crate::config::get_max_thread_size;
use crate::routing::params::{ParamTemplate, RouteParams};

use crate::middlewares::auth::AuthConfig;
use crate::middlewares::auth::TokenSource;
use crate::middlewares::cors::{AllowedOrigins, CorsConfig};
use crate::middlewares::helmet::{HelmetConfig, HelmetLevel, HelmetTarget};
use crate::middlewares::limiter::LimiterConfig;
use crate::middlewares::limiter::LimiterIdentifier;
use crate::middlewares::limiter::LimiterRate;
use crate::middlewares::limiter::RateLimitAlgorithm;
use crate::middlewares::rewrites::{RewriteEngine, TrailingSlashAction, UriRewrite, check_target};

use super::blocks::*;
use super::parser::parse_raw_master;
use crate::config::domain::*;

#[derive(Debug, Clone)]
pub struct CompileError {
    pub message: String,
    /// Warnings are reported but do not reject the configuration.
    pub warning: bool,
}

impl CompileError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self { message: msg.into(), warning: false }
    }

    pub fn warning(msg: impl Into<String>) -> Self {
        Self { message: msg.into(), warning: true }
    }
}

impl std::fmt::Display for CompileError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

type CResult<T> = Result<T, Vec<CompileError>>;

// see https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age
pub const CORS_MAX_AGE_LIMIT_SEC: u32 = 86400;

pub fn compile(raw: &RawConfig) -> CResult<OphanConfig> {
    let mut errors: Vec<CompileError> = Vec::new();
    let master = compile_master(&raw.master, &mut errors);
    let mut gateways = AHashMap::with_capacity(raw.gateways.len());

    let mut listeners = Vec::with_capacity(raw.gateways.iter().map(|(_, g)| g.listeners.len()).sum());
    let mut upstreams = Vec::with_capacity(raw.gateways.iter().map(|(_, g)| g.upstreams.len()).sum());

    for (name, gateway) in &raw.gateways {
        if let Some(compiled_gateway) = compile_gateway(gateway, &mut errors) {
            listeners.extend(compiled_gateway.listeners.iter().cloned());
            upstreams.extend(compiled_gateway.upstreams.iter().cloned());

            gateways.insert(ImmerStr::from(*name), compiled_gateway);
        }
    }

    if listeners.is_empty() {
        errors.push(CompileError::new(
            "no listener is configured: add a `listener` to a gateway so ophan has an address to serve on".to_string(),
        ));
    }

    check_xdp_ports(&listeners, &mut errors);

    let (warnings, errors): (Vec<_>, Vec<_>) = errors.into_iter().partition(|e| e.warning);

    for warning in &warnings {
        eprintln!("warning: {warning}");
        tracing::warn!("config: {warning}");
    }

    if errors.is_empty() {
        Ok(OphanConfig {
            master,
            gateways,
            listeners: listeners.into_boxed_slice(),
            upstreams: upstreams.into_boxed_slice(),
            master_tracker: None,
            gateway_trackers: AHashMap::new(),
        })
    } else {
        Err(errors)
    }
}

pub fn get_config_pid(config_path: &Path) -> Option<PathBuf> {
    let content = std::fs::read_to_string(config_path).ok()?;
    let raw = parse_raw_master(&content).ok()?;
    let pid = raw.pid?.trim();
    if pid.is_empty() { None } else { Some(PathBuf::from(pid)) }
}

fn compile_master(raw: &RawMaster, errors: &mut Vec<CompileError>) -> MasterConfig {
    let max_threads_size = get_max_thread_size().max(1);
    let workers = match &raw.workers {
        RawWorkers::Auto => max_threads_size,
        RawWorkers::Count(n) => {
            let n = *n;
            if n > max_threads_size * 4 {
                errors.push(CompileError::new(format!(
                    "workers count {} exceeds reasonable limit ({}), using {}",
                    n,
                    max_threads_size * 4,
                    max_threads_size
                )));

                max_threads_size
            } else if n == 0 {
                errors.push(CompileError::new("workers count must be at least 1".to_string()));
                1
            } else {
                n
            }
        },
    };

    let pid = raw.pid.map(str::trim).filter(|p| !p.is_empty()).map(str::to_string);
    if pid.is_some() && !cfg!(all(unix, feature = "upgrade")) {
        errors.push(CompileError::warning(
            "master: 'pid' is ignored, this build has no zero-downtime upgrade".to_string(),
        ));
    }

    MasterConfig {
        name: raw.name.into(),
        user: raw.user.map(str::to_string),
        workers,
        pid,
        max_open_files: raw.max_open_files.filter(|&limit| {
            if limit < 64 {
                errors.push(CompileError::new(format!(
                    "max_open_files = {limit} is too low to serve, use at least 64"
                )));
            }
            limit >= 64
        }),
        includes: raw.includes.iter().map(|s| s.to_string()).collect(),
        log: raw.log.as_ref().map(|log| compile_log(log, errors)).unwrap_or_default(),
        admin: raw.admin.as_ref().and_then(|admin| compile_admin(admin, errors)),
        shutdown: raw.shutdown.as_ref().map(compile_shutdown).unwrap_or_default(),
        reload: ReloadConfig { watch: raw.reload.as_ref().and_then(|r| r.watch).flatten() },
        tracing: raw.tracing.as_ref().map(|t| compile_tracing(t, errors)).unwrap_or_default(),
    }
}

fn compile_log_output(block: &str, output: &str, errors: &mut Vec<CompileError>) -> LogOutput {
    if output.trim().is_empty() {
        errors.push(CompileError::new(format!(
            "{block}: 'output' must be stderr, stdout or a file path"
        )));
    }
    LogOutput::from(output)
}

fn compile_log(raw: &RawLog, errors: &mut Vec<CompileError>) -> LogConfig {
    fn parse<T: FromStr<Err = String> + Default>(what: &str, raw: Option<&str>, errors: &mut Vec<CompileError>) -> T {
        raw.map_or(Ok(T::default()), T::from_str).unwrap_or_else(|e| {
            errors.push(CompileError::new(format!("logging: {what}: {e}")));
            T::default()
        })
    }

    let format = parse::<LogFormat>("format", raw.format, errors);
    let level = parse::<LogLevel>("level", raw.level, errors);

    let output = raw.output.map(|o| compile_log_output("logging", o, errors)).unwrap_or_default();

    let access_log = raw.access_log.as_ref().and_then(|access| {
        let output = access.output.map_or(LogOutput::Stdout, |o| compile_log_output("access_log", o, errors));
        access.enabled.unwrap_or(true).then_some(output)
    });

    LogConfig { format, level, output, access_log }
}

fn compile_admin_endpoint(
    what: &str,
    raw: Option<RawAdminEndpoint>,
    default: &str,
    errors: &mut Vec<CompileError>,
) -> Option<String> {
    match raw.unwrap_or(RawAdminEndpoint::Enabled(true)) {
        RawAdminEndpoint::Enabled(false) => None,
        RawAdminEndpoint::Enabled(true) => Some(default.to_string()),
        RawAdminEndpoint::Path(path) if !path.starts_with('/') || path.bytes().any(|b| b.is_ascii_control() || b == b' ') => {
            errors.push(CompileError::new(format!(
                "admin: {what} path '{path}' must start with '/' and have no spaces"
            )));
            None
        },
        RawAdminEndpoint::Path(path) => {
            Some(path.trim_end_matches('/').to_string()).filter(|p| !p.is_empty()).or(Some("/".into()))
        },
    }
}

/// The `admin` block of `master` alone, for the probe command.
pub fn compile_master_admin(raw: &RawMaster) -> CResult<Option<AdminConfig>> {
    let mut errors = Vec::new();
    let admin = raw.admin.as_ref().and_then(|admin| compile_admin(admin, &mut errors));
    errors.retain(|e| !e.warning);
    if errors.is_empty() { Ok(admin) } else { Err(errors) }
}

fn compile_admin(raw: &RawAdmin, errors: &mut Vec<CompileError>) -> Option<AdminConfig> {
    let Some(listen) = raw.listen else {
        errors.push(CompileError::new("admin: 'listen' is required".to_string()));
        return None;
    };

    let listen = match ListenerAddress::from_str(listen) {
        Ok(addr) => addr,
        Err(e) => {
            errors.push(CompileError::new(format!("admin: invalid listen address '{listen}': {e}")));
            return None;
        },
    };

    let metrics = compile_admin_endpoint("metrics", raw.metrics, AdminConfig::DEFAULT_METRICS_PATH, errors);
    let health = compile_admin_endpoint("health", raw.health, AdminConfig::DEFAULT_HEALTH_PATH, errors);

    if metrics.is_none() && health.is_none() {
        errors.push(CompileError::warning(
            "admin: metrics and health are both disabled, the listener serves nothing",
        ));
    }

    if let (Some(metrics), Some(health)) = (&metrics, &health)
        && AdminConfig::PROBES.iter().any(|probe| *metrics == AdminConfig::probe_path(health, probe))
    {
        errors.push(CompileError::new(format!(
            "admin: metrics path '{metrics}' is one of the health probes under '{health}'"
        )));
    }

    Some(AdminConfig { listen, metrics, health })
}

fn compile_shutdown(raw: &RawShutdown) -> ShutdownConfig {
    let default = ShutdownConfig::default();
    ShutdownConfig {
        drain_delay: raw.drain_delay.unwrap_or(default.drain_delay),
        timeout: raw.timeout.unwrap_or(default.timeout),
    }
}

fn compile_tracing(raw: &RawTracing, errors: &mut Vec<CompileError>) -> TracingConfig {
    let mut propagation = TracePropagation::default();
    match &raw.propagate {
        None => propagation.w3c = true,
        Some(formats) => {
            for format in formats {
                match *format {
                    "w3c" => propagation.w3c = true,
                    "b3" => propagation.b3 = true,
                    other => errors.push(CompileError::new(format!(
                        "tracing: unknown propagation format '{other}', expected 'w3c' or 'b3'"
                    ))),
                }
            }
        },
    }

    let otlp = raw.otlp.as_ref().and_then(|otlp| {
        let Some(endpoint) = otlp.endpoint else {
            errors.push(CompileError::new("tracing: otlp: 'endpoint' is required"));
            return None;
        };

        if !endpoint.starts_with("http://") && !endpoint.starts_with("https://") {
            errors.push(CompileError::new(format!(
                "tracing: otlp: endpoint '{endpoint}' must be an http(s) URL"
            )));
            return None;
        }

        let sample = otlp.sample.unwrap_or(1.0);
        if !(0.0..=1.0).contains(&sample) {
            errors.push(CompileError::new(format!(
                "tracing: otlp: sample {sample} must be between 0 and 1"
            )));
            return None;
        }

        Some(OtlpConfig { endpoint: endpoint.to_string(), sample })
    });

    if otlp.is_some() && !propagation.w3c {
        errors.push(CompileError::new(
            "tracing: otlp exports W3C traces, add \"w3c\" to 'propagate'",
        ));
    }

    TracingConfig { propagation, otlp }
}

fn compile_discovery(
    upstream: &str,
    raw: &RawDiscovery,
    has_static_servers: bool,
    errors: &mut Vec<CompileError>,
) -> Option<DiscoveryConfig> {
    let error = |errors: &mut Vec<CompileError>, msg: String| {
        errors.push(CompileError::new(format!("upstream '{upstream}': discovery: {msg}")));
        None
    };

    if has_static_servers {
        return error(errors, "use either 'static_servers' or 'discovery', not both".to_string());
    }

    let driver = match raw.driver {
        None => return error(errors, "'driver' is required".to_string()),
        Some("dns") => {
            let Some(target) = raw.dns else {
                return error(
                    errors,
                    "the dns driver needs 'dns', a name and a port such as \"api.internal:8080\"".to_string(),
                );
            };

            let Some((host, port)) = target.rsplit_once(':') else {
                return error(errors, format!("dns '{target}' needs a port, such as \"{target}:8080\""));
            };

            let port = match port.parse::<u16>() {
                Ok(port) if port > 0 => port,
                _ => return error(errors, format!("dns '{target}' has an invalid port '{port}'")),
            };

            let valid_host = !host.is_empty()
                && host.len() <= 253
                && host.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                });

            if !valid_host {
                return error(errors, format!("dns '{target}' is not a valid DNS name"));
            }

            DiscoveryDriver::Dns { host: host.to_ascii_lowercase(), port, nameserver: None }
        },
        Some(other @ ("kubernetes" | "consul")) => {
            return error(errors, format!("driver '{other}' is not supported yet, use 'dns'"));
        },
        Some(other) => return error(errors, format!("unknown driver '{other}', expected 'dns'")),
    };

    let refresh_interval = raw.refresh_interval.unwrap_or(DiscoveryConfig::DEFAULT_REFRESH_INTERVAL);
    if refresh_interval < std::time::Duration::from_secs(1) {
        return error(errors, "refresh_interval must be at least 1s".to_string());
    }

    Some(DiscoveryConfig { driver, refresh_interval, security: None })
}

struct GatewayScope<'a> {
    auth: &'a HashMap<String, Arc<AuthConfig>>,
    waf: &'a HashMap<String, Arc<WafConfig>>,
    cors: &'a HashMap<String, Arc<CorsConfig>>,
    limiter: &'a HashMap<String, Arc<LimiterConfig>>,
    helmet: &'a HashMap<String, HelmetConfig>,
    upstreams: &'a HashMap<ImmerStr, Arc<UpstreamConfig>>,
}

// ============================================================================
// COMPILE GATEWAY
// ============================================================================

fn compile_gateway(raw: &RawGateway, errors: &mut Vec<CompileError>) -> Option<GatewayConfig> {
    let name = raw.name.to_string();

    let auth_map = build_auth_map(raw, errors);
    let waf_map = build_waf_map(raw, errors);
    let cors_map = build_cors_map(raw, errors);
    let limiter_map = build_limiter_map(raw, errors);
    let helmet_map = build_helmet_map(raw, errors);

    let upstreams: Vec<Arc<UpstreamConfig>> = raw
        .upstreams
        .iter()
        .enumerate()
        .filter_map(|(index, ru)| compile_upstream(index, ru, errors))
        .collect();
    let upstreams = upstreams.into_boxed_slice();

    let upstream_map = upstreams.iter().map(|u| (u.name.clone(), u.clone())).collect();

    validate_upstream_names(&upstreams, errors);

    let listeners: Vec<Arc<ListenerConfig>> = raw.listeners.iter().filter_map(|rl| compile_listener(rl, errors)).collect();
    let listeners = listeners.into_boxed_slice();

    if raw.listeners.is_empty() {
        errors.push(CompileError::warning(format!(
            "gateway '{name}' has no listener, its routes are never served"
        )));
    }

    validate_listeners(&listeners, errors);

    let scope = GatewayScope {
        auth: &auth_map,
        waf: &waf_map,
        cors: &cors_map,
        limiter: &limiter_map,
        helmet: &helmet_map,
        upstreams: &upstream_map,
    };

    let path_routes = expand_routes(&raw.routes, errors);
    let routes: Vec<Arc<RoutesConfig>> = path_routes.iter().filter_map(|route| compile_route(route, &scope, errors)).collect();

    Some(GatewayConfig {
        name: name.into(),
        listeners,
        upstreams,
        routes: routes.into_boxed_slice(),
    })
}

// ============================================================================
// POLICY MAP BUILDERS
// ============================================================================

fn build_auth_map(raw: &RawGateway, errors: &mut Vec<CompileError>) -> HashMap<String, Arc<AuthConfig>> {
    let mut map = HashMap::new();
    for rp in &raw.policies {
        if let RawPolicy::Auth { name, config } = rp {
            if config.audience_legacy {
                errors.push(CompileError::warning(format!("policy auth '{name}': {AUDIENCE_DEPRECATED}")));
            }
            match build_auth_from_raw(config) {
                Ok(cfg) => {
                    map.insert(name.to_string(), Arc::new(cfg));
                },
                Err(e) => errors.push(CompileError::new(format!("policy auth '{}': {}", name, e))),
            }
        }
    }
    map
}

fn build_waf_map(raw: &RawGateway, errors: &mut Vec<CompileError>) -> HashMap<String, Arc<WafConfig>> {
    let mut map = HashMap::new();
    for rp in &raw.policies {
        if let RawPolicy::Waf { name, config } = rp {
            match build_waf_from_raw(config) {
                Ok(cfg) => {
                    map.insert(name.to_string(), Arc::new(cfg));
                },
                Err(e) => errors.push(CompileError::new(format!("policy waf '{}': {}", name, e))),
            }
        }
    }
    map
}

fn build_cors_map(raw: &RawGateway, errors: &mut Vec<CompileError>) -> HashMap<String, Arc<CorsConfig>> {
    let mut map = HashMap::new();
    for rp in &raw.policies {
        if let RawPolicy::Cors { name, config } = rp {
            match build_cors_from_raw(config) {
                Ok(cfg) => {
                    map.insert(name.to_string(), Arc::new(cfg));
                },
                Err(e) => errors.push(CompileError::new(format!("policy cors '{}': {}", name, e))),
            }
        }
    }
    map
}

fn build_limiter_map(raw: &RawGateway, errors: &mut Vec<CompileError>) -> HashMap<String, Arc<LimiterConfig>> {
    let mut map = HashMap::new();
    for rp in &raw.policies {
        if let RawPolicy::Limiter { name, config } = rp {
            match build_limiter_from_raw(config) {
                Ok(mut cfg) => {
                    cfg.scope = limiter_scope(&format!("policy:{name}"), &cfg);
                    map.insert(name.to_string(), Arc::new(cfg));
                },
                Err(e) => errors.push(CompileError::new(format!("policy limiter '{}': {}", name, e))),
            }
        }
    }
    map
}

// ============================================================================
// LISTENER
// ============================================================================

/// Loads the certificate, key and client CA the way the TLS acceptor does at startup, so a
/// file that cannot be read, a malformed PEM or a key that does not match the certificate is
/// reported here instead of aborting the server. Returns the fingerprint of the files.
fn check_tls_files(name: &str, cert: &str, key: &str, client_ca: Option<(&str, &[u8])>, errors: &mut Vec<CompileError>) -> u64 {
    let read = |kind: &str, path: &str, errors: &mut Vec<CompileError>| match std::fs::read(path) {
        Ok(pem) => Some(pem),
        Err(e) => {
            errors.push(CompileError::new(format!("listener '{name}': ssl {kind} '{path}': {e}")));
            None
        },
    };

    let (Some(cert_pem), Some(key_pem)) = (read("cert", cert, errors), read("key", key, errors)) else {
        return 0;
    };

    let mut builder = pingora::tls::ConfigBuilder::new();

    if let Err(e) = builder.load_pem(&cert_pem, &key_pem) {
        errors.push(CompileError::new(format!(
            "listener '{name}': ssl cert '{cert}' and key '{key}' cannot be loaded: {e}"
        )));
    }

    if let Some((path, pem)) = client_ca
        && let Err(e) = builder.trust_pem(pem)
    {
        errors.push(CompileError::new(format!("listener '{name}': ssl client_ca '{path}': {e}")));
    }

    tls_fingerprint(&cert_pem, &key_pem, client_ca.map(|(_, pem)| pem))
}

fn compile_listener(raw: &RawListener, errors: &mut Vec<CompileError>) -> Option<Arc<ListenerConfig>> {
    let name = raw.name.to_string();

    let address = match ListenerAddress::try_from(raw.address) {
        Ok(t) => t,
        Err(e) => {
            errors.push(CompileError::new(format!("listener '{}': {}", name, e)));
            return None;
        },
    };

    let mut protocols = Vec::with_capacity(raw.protocols.len());
    for p in &raw.protocols {
        match NetworkProtocol::try_from(*p) {
            Ok(proto) => protocols.push(proto),
            Err(e) => errors.push(CompileError::new(format!("listener '{}': {}", name, e))),
        }
    }

    let security = match &raw.tls {
        Some(ssl) => {
            let min_version = if ssl.versions.is_empty() {
                TlsVersion::default()
            } else {
                TlsVersion::try_from(ssl.versions.as_slice())
                    .map_err(|e| {
                        errors.push(CompileError::new(format!("listener '{}': ssl version '{}' ", name, e)));
                    })
                    .ok()?
            };

            let client_ca = match ssl.client_ca {
                None => None,
                Some(path) => match std::fs::read(path) {
                    Ok(pem) => Some(pem),
                    Err(e) => {
                        errors.push(CompileError::new(format!(
                            "listener '{}': ssl client_ca '{}': {}",
                            name, path, e
                        )));
                        None
                    },
                },
            };

            let fingerprint = check_tls_files(&name, ssl.cert, ssl.key, ssl.client_ca.zip(client_ca.as_deref()), errors);

            let client_auth_required = match ssl.client_auth {
                None => client_ca.is_some(),
                Some("required") => true,
                Some("none") => false,
                Some("optional") => {
                    // The TLS backend currently only conveys a client_auth_required bool
                    // (domain.rs -> vendored s2n TlsSettings::build), so "optional" would
                    // silently degrade to "none": presented client certificates would
                    // never be requested or validated against client_ca. Supporting it
                    // needs a vendored-listener patch (upstreamable); until that lands,
                    // reject the value instead of serving a silently weakened mTLS
                    // configuration.
                    errors.push(CompileError::new(format!(
                        "listener '{}': ssl client_auth = \"optional\" is not supported by the TLS backend; use \"required\" or \"none\"",
                        name
                    )));
                    false
                },
                Some(other) => {
                    errors.push(CompileError::new(format!(
                        "listener '{}': ssl client_auth '{}' is not supported, expected 'required' or 'none'",
                        name, other
                    )));
                    false
                },
            };

            if !ssl.ciphers.is_empty() {
                errors.push(CompileError::warning(format!(
                    "listener '{}': ssl ciphers are ignored, the cipher suite follows the TLS versions policy",
                    name
                )));
            }

            let http2 = protocols.iter().any(NetworkProtocol::is_http2);

            SecurityConfig::Tls {
                certs: TlsCerts {
                    cert: ssl.cert.to_string(),
                    key: ssl.key.to_string(),
                    client_ca,
                    client_ca_path: ssl.client_ca.map(str::to_string),
                    client_auth_required,
                    fingerprint,
                },
                alpn_protocols: http2.then_some(ALPN::H2H1),
                min_version,
            }
        },
        None => SecurityConfig::default(),
    };

    let mut listener = ListenerConfig::new(name, address);
    listener.protocols = protocols.into_boxed_slice();
    listener.security = security;

    // Compile limits
    if let Some(ref limits) = raw.limits {
        if let Some(connections) = limits.connections {
            listener.connection.max_connections = Some(connections as u32);
            errors.push(CompileError::warning(format!(
                "listener '{}': limits.connections is not enforced yet",
                listener.name
            )));
        }
        if let Some(ref request_size) = limits.request_size {
            listener.connection.max_request_size = Some(*request_size);
        }
        listener.connection.max_header_size = limits.header_size;
    }

    // Compile timeouts
    if let Some(ref timeouts) = raw.timeouts {
        listener.connection.idle_timeout = timeouts.idle;
        listener.connection.keepalive_timeout = timeouts.keepalive;
        listener.connection.header_timeout = timeouts.header;
    }

    let (firewall, xdp, trusted_proxies) = compile_listener_access(raw, &listener.address, errors);
    listener.firewall = firewall;
    listener.xdp = xdp;
    listener.trusted_proxies = trusted_proxies;
    listener.permissions = compile_permissions(raw.name, raw.permissions, &listener.address, errors);

    Some(Arc::new(listener))
}

// ============================================================================
// UPSTREAM
// ============================================================================

fn compile_upstream(index: usize, raw: &RawUpstream, errors: &mut Vec<CompileError>) -> Option<Arc<UpstreamConfig>> {
    let name = ImmerStr::new(raw.name);

    let balance_strategy = match raw.balance_strategy {
        Some(s) => match BalanceStrategy::from_str(s) {
            Ok(b) => b,
            Err(e) => {
                errors.push(CompileError::new(format!("upstream '{}': {}", name, e)));
                BalanceStrategy::default()
            },
        },
        None => BalanceStrategy::default(),
    };

    let servers = compile_servers(&name, &raw.static_servers, errors);
    let discovery = raw
        .discovery
        .as_ref()
        .and_then(|d| compile_discovery(&name, d, !raw.static_servers.is_empty(), errors));

    if raw.discovery.is_none() && raw.static_servers.is_empty() {
        errors.push(CompileError::new(format!(
            "upstream '{name}': needs 'static_servers' or a 'discovery' block"
        )));
    }
    let health_check = match &raw.health_check {
        Some(hc) => match compile_health_check(hc) {
            Ok(h) => Some(h),
            Err(e) => {
                errors.push(CompileError::new(format!("upstream '{}': {}", name, e)));
                None
            },
        },
        None => None,
    };

    let tls = raw.tls.as_ref().and_then(|tls| compile_upstream_tls(&name, tls, &servers, errors));
    let circuit_breaker = raw.circuit_breaker.as_ref().and_then(|raw| compile_circuit_breaker(&name, raw, errors));

    Some(Arc::new(UpstreamConfig {
        id: UpstreamId(index),
        name,
        servers: servers.into_boxed_slice(),
        tls,
        balance_strategy,
        health_check,
        circuit_breaker,
        discovery,
    }))
}

fn compile_circuit_breaker(name: &str, raw: &RawCircuitBreaker, errors: &mut Vec<CompileError>) -> Option<CircuitBreakerConfig> {
    let defaults = CircuitBreakerConfig::default();
    let ejection_time = raw.ejection_time.unwrap_or(defaults.ejection_time);
    let config = CircuitBreakerConfig {
        consecutive_failures: raw.consecutive_failures.unwrap_or(defaults.consecutive_failures),
        failure_statuses: raw.failure_statuses.clone().map_or(defaults.failure_statuses, Vec::into_boxed_slice),
        ejection_time,
        max_ejection_time: raw.max_ejection_time.unwrap_or(defaults.max_ejection_time.max(ejection_time)),
        max_ejection_percent: raw.max_ejection_percent.unwrap_or(defaults.max_ejection_percent),
        max_requests: raw.max_requests,
    };

    let mut problems = Vec::new();
    if config.consecutive_failures == 0 {
        problems.push("consecutive_failures must be at least 1".to_string());
    }
    if let Some(status) = config.failure_statuses.iter().find(|s| !(400..=599).contains(*s)) {
        problems.push(format!("failure_statuses: {status} is not a 4xx or 5xx status"));
    }
    if config.ejection_time.is_zero() {
        problems.push("ejection_time must be greater than 0".to_string());
    }
    if config.max_ejection_time < config.ejection_time {
        problems.push("max_ejection_time must not be shorter than ejection_time".to_string());
    }
    if config.max_ejection_percent > 100 {
        problems.push("max_ejection_percent must be between 0 and 100".to_string());
    }
    if config.max_requests == Some(0) {
        problems.push("max_requests must be at least 1".to_string());
    }

    if problems.is_empty() {
        return Some(config);
    }
    for problem in problems {
        errors.push(CompileError::new(format!("upstream '{name}': circuit_breaker {problem}")));
    }
    None
}

fn compile_upstream_tls(
    name: &str,
    raw: &RawUpstreamTls,
    servers: &[UpstreamServer],
    errors: &mut Vec<CompileError>,
) -> Option<Arc<UpstreamTlsConfig>> {
    let errors_before = errors.iter().filter(|e| !e.warning).count();

    let min_version = if raw.versions.is_empty() {
        TlsVersion::default()
    } else {
        match TlsVersion::try_from(raw.versions.as_slice()) {
            Ok(version) => version,
            Err(e) => {
                errors.push(CompileError::new(format!("upstream '{name}': tls versions: {e}")));
                TlsVersion::default()
            },
        }
    };

    let verify = raw.verify.unwrap_or(true);
    if !verify {
        errors.push(CompileError::warning(format!(
            "upstream '{name}': tls.verify = false, the certificates of its servers are not verified"
        )));
    } else if raw.sni.is_none() {
        for server in servers.iter().filter(|s| !matches!(s.address, UpstreamAddress::Host(_))) {
            errors.push(CompileError::new(format!(
                "upstream '{name}': server '{}' has no host name to verify, set tls.sni to the name in its certificate",
                server.address
            )));
        }
    }

    let mut read = |kind: &str, path: &str| match std::fs::read(path) {
        Ok(pem) => Some(pem),
        Err(e) => {
            errors.push(CompileError::new(format!("upstream '{name}': tls {kind} '{path}': {e}")));
            None
        },
    };

    let ca = raw.ca.and_then(|path| read("ca", path));
    let cert_key = match (raw.cert, raw.key) {
        (Some(cert), Some(key)) => read("cert", cert).zip(read("key", key)),
        (None, None) => None,
        _ => {
            errors.push(CompileError::new(format!(
                "upstream '{name}': tls.cert and tls.key go together (client certificate for mTLS)"
            )));
            None
        },
    };

    let mut builder = pingora::tls::ConfigBuilder::new();
    if let (Some(path), Some(pem)) = (raw.ca, &ca)
        && let Err(e) = builder.trust_pem(pem)
    {
        errors.push(CompileError::new(format!("upstream '{name}': tls ca '{path}': {e}")));
    }
    if let (Some(cert), Some(key), Some((cert_pem, key_pem))) = (raw.cert, raw.key, &cert_key)
        && let Err(e) = builder.load_pem(cert_pem, key_pem)
    {
        errors.push(CompileError::new(format!(
            "upstream '{name}': tls cert '{cert}' and key '{key}' cannot be loaded: {e}"
        )));
    }

    if errors.iter().filter(|e| !e.warning).count() > errors_before {
        return None;
    }

    let files: Box<[String]> = [raw.ca, raw.cert, raw.key].into_iter().flatten().map(str::to_string).collect();
    let fingerprint =
        contents_fingerprint(ca.iter().chain(cert_key.iter().flat_map(|(cert, key)| [cert, key])).map(Vec::as_slice));

    Some(Arc::new(UpstreamTlsConfig {
        sni: raw.sni.map(str::to_string),
        verify,
        ca: ca.map(|pem| Arc::new(pingora::protocols::tls::CaType::new(pem))),
        client_cert_key: cert_key.map(|(cert, key)| Arc::new(pingora::utils::tls::CertKey::new(cert, key))),
        min_version,
        files,
        fingerprint,
    }))
}

fn compile_servers(upstream_name: &str, servers: &[RawUpstreamServer], errors: &mut Vec<CompileError>) -> Vec<UpstreamServer> {
    servers
        .iter()
        .filter_map(|s| match parse_detailed_server(s) {
            Ok(s) => Some(s),
            Err(e) => {
                errors.push(CompileError::new(format!("upstream '{}': {}", upstream_name, e)));
                None
            },
        })
        .collect()
}

fn parse_detailed_server(raw: &RawUpstreamServer) -> Result<UpstreamServer, String> {
    let address = UpstreamAddress::try_from(raw.endpoint)?;
    let protocol = match raw.protocol {
        Some(s) => NetworkProtocol::try_from(s)?,
        None => NetworkProtocol::default(),
    };

    if raw.weight == 0 {
        return Err(format!("server '{}': weight must be at least 1", raw.endpoint));
    }

    let mut server = UpstreamServer::new(address);

    server.weight = raw.weight as u32;
    server.protocol = protocol;

    Ok(server)
}

fn compile_health_check(raw: &RawHealthCheck) -> Result<HealthCheckConfig, String> {
    let path = match raw.path {
        Some(p) if !p.starts_with('/') => return Err(format!("health_check: path '{p}' must start with '/'")),
        Some(p) if p.bytes().any(|b| b.is_ascii_control() || b == b' ') => {
            return Err(format!("health_check: path '{p}' contains invalid characters"));
        },
        p => p.map(str::to_string),
    };
    let interval = raw.interval.unwrap_or(Duration::from_secs(10));
    let timeout = raw.timeout.unwrap_or(Duration::from_secs(5));
    let unhealthy_threshold = raw.unhealthy_threshold.unwrap_or(3);
    let healthy_threshold = raw.healthy_threshold.unwrap_or(2);

    Ok(HealthCheckConfig {
        path,
        interval,
        timeout,
        unhealthy_threshold,
        healthy_threshold,
    })
}

// ============================================================================
// ROUTE
// ============================================================================

/// Flattens `route` and `host` blocks into path routes, rejecting two routes of the same
/// host and path that share a method, or that are declared by both a `route` and a `host`
/// block.
fn expand_routes<'a>(raw: &[RawRoute<'a>], errors: &mut Vec<CompileError>) -> Vec<RawPathRoute<'a>> {
    let mut routes: Vec<(RawPathRoute<'a>, bool)> = Vec::with_capacity(raw.len());

    for route in raw {
        match route {
            RawRoute::Path(path) => routes.push((path.clone(), false)),
            RawRoute::Host(host) => match host.expand() {
                Ok(expanded) => routes.extend(expanded.into_iter().map(|route| (route, true))),
                Err(e) => errors.push(CompileError::new(format!("host {:?}: {e}", host.hosts))),
            },
        }
    }

    for (i, (a, a_from_host)) in routes.iter().enumerate() {
        for (b, b_from_host) in &routes[i + 1..] {
            if a.path.trim_end_matches('/') != b.path.trim_end_matches('/') {
                continue;
            }

            let Some(host) = shared_host(&a.hosts, &b.hosts) else {
                continue;
            };

            if a_from_host != b_from_host {
                errors.push(CompileError::new(format!(
                    "path '{}' on host '{host}' is declared by both a route block and a host block",
                    a.path
                )));
            } else if route_methods(a).intersects(&route_methods(b)) {
                errors.push(CompileError::new(format!(
                    "path '{}' on host '{host}' is declared twice with a common method",
                    a.path
                )));
            }
        }
    }

    routes.into_iter().map(|(route, _)| route).collect()
}

/// A host both lists serve; routes without hosts serve the local host names.
fn shared_host<'a>(a: &[&'a str], b: &[&'a str]) -> Option<&'a str> {
    let (a, b) = (effective_hosts(a), effective_hosts(b));
    a.iter().copied().find(|h| b.iter().any(|o| o.eq_ignore_ascii_case(h)))
}

/// Hosts a route serves: the listed ones, or the local host names when none is listed.
fn effective_hosts<'a>(hosts: &[&'a str]) -> Vec<&'a str> {
    if hosts.is_empty() {
        ophan_router::LOCAL_HOSTS.to_vec()
    } else {
        hosts.to_vec()
    }
}

/// A host name as a route matches it: `*`, `*.suffix`, a name or an IP address, without a port.
fn validate_host(host: &str) -> Result<(), String> {
    if host == ophan_router::ANY_HOST {
        return Ok(());
    }

    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(());
    }

    if host.starts_with('[') {
        return Err(format!("host '{host}': write IPv6 addresses without brackets"));
    }

    let name = host.strip_prefix("*.").unwrap_or(host);
    let trimmed = name.strip_suffix('.').unwrap_or(name);

    if trimmed.contains(':') {
        return Err(format!(
            "host '{host}': hosts match without the port; the port belongs to the listener"
        ));
    }

    let valid_label = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            && !label.starts_with('-')
            && !label.ends_with('-')
    };

    if trimmed.is_empty() || trimmed.len() > 253 || !trimmed.split('.').all(valid_label) {
        return Err(format!(
            "host '{host}' is not valid: use a name such as \"api.example.com\", a wildcard such as \"*.example.com\", an IP address, or \"*\" for any host"
        ));
    }

    Ok(())
}

/// Methods a route accepts; none listed means all of them.
fn route_methods(route: &RawPathRoute) -> HttpMethodSet {
    match route.methods.is_empty() {
        true => HttpMethodSet::all(),
        false => HttpMethodSet::from_str_iter(&route.methods),
    }
}

/// Warns when the route accepts a protocol its upstream servers are not configured to carry.
fn check_upstream_protocols(path: &str, protocols: RouteProtocols, upstream: &UpstreamConfig, errors: &mut Vec<CompileError>) {
    if protocols.is_any() {
        return;
    }

    let servers = &upstream.servers;
    if protocols.accepts(RequestProtocol::WebSocket) && !servers.is_empty() && servers.iter().all(|s| s.protocol.is_grpc()) {
        errors.push(CompileError::warning(format!(
            "route '{path}': accepts websocket but every server of upstream '{}' uses protocol \"grpc\"; \
             upgrades are sent over HTTP/1.1, which gRPC servers do not speak",
            upstream.name
        )));
    }
    if protocols.accepts(RequestProtocol::Grpc) && !servers.iter().any(|s| s.protocol.is_http2()) {
        errors.push(CompileError::warning(format!(
            "route '{path}': accepts grpc but no server of upstream '{}' uses protocol \"grpc\" or \"http2\"",
            upstream.name
        )));
    }
}

fn compile_route(route: &RawPathRoute, scope: &GatewayScope, errors: &mut Vec<CompileError>) -> Option<Arc<RoutesConfig>> {
    let path = route.path.to_string();
    for host in &route.hosts {
        if let Err(e) = validate_host(host) {
            errors.push(CompileError::new(format!("route '{path}': {e}")));
        }
    }
    let hosts = effective_hosts(&route.hosts).into_iter().map(str::to_string).collect::<Vec<_>>();
    let methods = HttpMethodSet::from_str_iter(&route.methods);
    let backend = compile_route_backend(route, scope, errors)?;

    let mut protocols = Vec::with_capacity(route.protocols.len());
    for p in &route.protocols {
        match NetworkProtocol::try_from(*p) {
            Ok(proto) => protocols.push(proto),
            Err(e) => errors.push(CompileError::new(format!("route '{}': {}", path, e))),
        }
    }

    let protocols = RouteProtocols::new(&protocols);
    if let BackendTarget::Upstream(upstream) = &backend {
        check_upstream_protocols(&path, protocols, upstream, errors);
    }

    let mut auth: Option<Arc<AuthConfig>> = None;
    let mut waf: Option<Arc<WafConfig>> = None;
    let mut cors: Option<Arc<CorsConfig>> = None;
    let mut limiter: Option<Arc<LimiterConfig>> = None;
    let mut helmet: Option<HelmetConfig> = None;

    if let Some(ref policies) = route.policies {
        if let Some(action) = policies.auth.as_ref().filter(|a| !a.is_off()) {
            if uses_legacy_audience(action) {
                errors.push(CompileError::warning(format!("route '{path}': auth: {AUDIENCE_DEPRECATED}")));
            }
            match resolve_auth(action, scope) {
                Ok(cfg) => auth = Some(cfg),
                Err(e) => errors.push(CompileError::new(format!("route '{}': {}", path, e))),
            }
        }
        if let Some(action) = policies.waf.as_ref().filter(|a| !a.is_off()) {
            match resolve_waf(action, scope) {
                Ok(cfg) => waf = Some(cfg),
                Err(e) => errors.push(CompileError::new(format!("route '{}': {}", path, e))),
            }
            errors.push(CompileError::warning(format!(
                "route '{}': the WAF engine is disabled in this build, the waf policy has no effect",
                path
            )));
        }
        if let Some(action) = policies.cors.as_ref().filter(|a| !a.is_off()) {
            match resolve_cors(action, scope) {
                Ok(cfg) => cors = Some(cfg),
                Err(e) => errors.push(CompileError::new(format!("route '{}': {}", path, e))),
            }
        }
        if let Some(action) = policies.helmet.as_ref() {
            match resolve_helmet(action, scope) {
                Ok(cfg) => helmet = Some(cfg),
                Err(e) => errors.push(CompileError::new(format!("route '{}': {}", path, e))),
            }
        }
        if let Some(action) = policies.limiter.as_ref().filter(|a| !a.is_off()) {
            let identity = match (route.hosts.is_empty(), route.methods.is_empty()) {
                (true, true) => path.clone(),
                _ => format!("{}|{}|{}", route.hosts.join(","), route.methods.join("|"), path),
            };
            match resolve_limiter(action, scope, &identity) {
                Ok(cfg) => limiter = Some(cfg),
                Err(e) => errors.push(CompileError::new(format!("route '{}': {}", path, e))),
            }
        }
    }

    let rewrite = route.rewrite.as_ref().and_then(|raw| compile_rewrite(&path, raw, errors));
    let timeouts = route.timeouts.as_ref().map(|rt| RouteTimeouts {
        connect: rt.connect,
        read: rt.read,
        send: rt.send,
        tunnel: rt.tunnel,
        ..Default::default()
    });
    let streaming = route.streaming.as_ref().map(|rs| RouteStreaming {
        buffering: rs.buffering.unwrap_or(true),
        chunked: rs.chunked.unwrap_or(true),
    });
    if route.streaming.as_ref().is_some_and(|rs| rs.chunked.is_some()) {
        errors.push(CompileError::warning(format!(
            "route '{}': streaming.chunked is ignored, framing follows the upstream response",
            path
        )));
    }
    let headers = compile_headers(&path, route.headers.as_ref(), errors);

    Some(Arc::new(RoutesConfig {
        path,
        hosts: hosts.into_boxed_slice(),
        methods,
        protocols,
        backend,
        auth,
        waf,
        cors,
        limiter,
        helmet,
        rewrite,
        headers,
        timeouts,
        streaming,
    }))
}

fn compile_route_backend(route: &RawPathRoute, scope: &GatewayScope, errors: &mut Vec<CompileError>) -> Option<BackendTarget> {
    match &route.backend {
        RawBackend::Upstream(name) => match scope.upstreams.get(*name) {
            Some(arc) => Some(BackendTarget::Upstream(Arc::clone(arc))),
            None => {
                errors.push(CompileError::new(format!(
                    "route '{}': unknown upstream '{}'",
                    route.path, name
                )));
                None
            },
        },
        RawBackend::Static(sb) => {
            let root = sb.root.to_string();
            let flags = {
                let mut f = FsFlags::secure();
                if let Some(listing) = sb.flags.listing {
                    f.set(FsFlags::DIRECTORY_LIST, listing);
                }
                if let Some(dotfiles) = sb.flags.dotfiles {
                    f.set(FsFlags::DOTFILES, dotfiles);
                }
                if let Some(index) = sb.flags.index {
                    f.set(FsFlags::INDEX_FILES, index);
                }
                if let Some(symlinks) = sb.flags.symlinks {
                    f.set(FsFlags::FOLLOW_SYMLINKS, symlinks);
                }
                f
            };

            let blacklist = match compile_exclude_patterns(&sb.exclude_paths, "static backend") {
                Ok(set) => Some(set),
                Err(e) => {
                    errors.push(CompileError::new(format!("route '{}': {}", route.path, e)));
                    None
                },
            };
            let static_config = ophan_static::ServeConfig {
                root: PathBuf::from(root),
                skip_patterns: blacklist,
                flags,
                security_headers: ophan_static::SecurityHeaders::default(),
                cache_ttl: None,
                indexes: None,
            };

            Some(BackendTarget::Static(Arc::new(StaticUpstream::Local(static_config))))
        },
    }
}

fn compile_rewrite(path: &str, raw: &RawUriRewrite, errors: &mut Vec<CompileError>) -> Option<UriRewrite> {
    let trailing_slash = match raw.trailing_slash.map(str::parse) {
        Some(Ok(action)) => action,
        Some(Err(())) => {
            errors.push(CompileError::new(format!(
                "route '{path}': trailing_slash '{}' must be \"ensure\", \"strip\" or \"keep\"",
                raw.trailing_slash.unwrap_or_default()
            )));
            return None;
        },
        None => TrailingSlashAction::default(),
    };

    if let Some(template) = raw.path {
        if !template.starts_with('/') {
            errors.push(CompileError::new(format!(
                "route '{path}': rewrite path '{template}' must start with '/'"
            )));
            return None;
        }
        if raw.strip_prefix.is_some() || raw.strip_suffix.is_some() || !raw.replaces.is_empty() {
            errors.push(CompileError::new(format!(
                "route '{path}': rewrite path replaces the whole path, it cannot be combined with strip_prefix, strip_suffix or replace"
            )));
            return None;
        }
        let template = ParamTemplate::parse(template, &RouteParams::from_pattern(path))
            .map_err(|e| errors.push(CompileError::new(format!("route '{path}': rewrite path {e}"))))
            .ok()?;
        if let Err(reason) = check_target(&template.render_with("x")) {
            errors.push(CompileError::new(format!("route '{path}': rewrite path {reason}")));
            return None;
        }
        return Some(UriRewrite::Path { template, trailing_slash });
    }

    let replaces = raw.replaces.iter().map(|(from, to)| (from.to_string(), to.to_string())).collect();
    match RewriteEngine::new(replaces, raw.strip_prefix, raw.strip_suffix, trailing_slash) {
        Ok(engine) => Some(UriRewrite::Rules(Arc::new(engine))),
        Err(e) => {
            errors.push(CompileError::new(format!("route '{path}': rewrite {e}")));
            None
        },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderStage {
    RequestIngress,
    RequestUpstream,
    ResponseOrigin,
    ResponseEgress,
}

impl HeaderStage {
    fn name(self) -> &'static str {
        match self {
            Self::RequestIngress => "request_ingress",
            Self::RequestUpstream => "request_upstream",
            Self::ResponseOrigin => "response_origin",
            Self::ResponseEgress => "response_egress",
        }
    }

    fn is_request(self) -> bool {
        matches!(self, Self::RequestIngress | Self::RequestUpstream)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HeaderOp {
    Remove,
    Set,
    Append,
}

/// Headers whose values frame the message (RFC 9112 §6): the gateway writes them.
const FRAMING_HEADERS: &[&str] = &["content-length", "transfer-encoding"];

/// Hop-by-hop headers (RFC 9110 §7.6.1): they describe one connection, which the gateway owns.
const HOP_BY_HOP_HEADERS: &[&str] = &["connection", "keep-alive", "proxy-connection", "te", "upgrade"];

/// Headers defined with a single value, which a second line would make ambiguous or invalid.
const SINGLE_VALUE_HEADERS: &[&str] = &[
    "access-control-allow-credentials",
    "access-control-allow-origin",
    "access-control-max-age",
    "age",
    "authorization",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "etag",
    "expires",
    "from",
    "host",
    "if-modified-since",
    "if-range",
    "if-unmodified-since",
    "last-modified",
    "location",
    "max-forwards",
    "proxy-authorization",
    "range",
    "referer",
    "retry-after",
    "server",
    "strict-transport-security",
    "user-agent",
    "x-content-type-options",
    "x-frame-options",
];

/// Why the HTTP specs rule out `op` on `name` at `stage`, if they do.
fn header_rule_violation(stage: HeaderStage, op: HeaderOp, name: &HeaderName) -> Option<String> {
    let name = name.as_str();
    let request = stage.is_request();

    if FRAMING_HEADERS.contains(&name) {
        return Some(format!("'{name}' frames the message (RFC 9112 §6), the gateway writes it"));
    }
    if HOP_BY_HOP_HEADERS.contains(&name) && op != HeaderOp::Remove {
        return Some(format!(
            "'{name}' is hop-by-hop (RFC 9110 §7.6.1), it describes a connection the gateway manages: only remove applies"
        ));
    }

    match name {
        "host" if !request => return Some("'host' is a request header".to_owned()),
        "host" if op == HeaderOp::Remove => return Some("a request needs its 'host' (RFC 9112 §3.2)".to_owned()),
        "host" if op == HeaderOp::Set && stage == HeaderStage::RequestIngress => {
            return Some("the route is resolved from 'host' before request_ingress: set it in request_upstream".to_owned());
        },
        "cookie" if !request => return Some("'cookie' is a request header".to_owned()),
        "set-cookie" if request => return Some("'set-cookie' is a response header".to_owned()),
        "set-cookie" if op == HeaderOp::Set => {
            return Some(
                "set would drop every cookie already set (RFC 6265 §3): append it in response_egress, after removing the ones to drop"
                    .to_owned(),
            );
        },
        _ => {},
    }

    if op == HeaderOp::Append && SINGLE_VALUE_HEADERS.contains(&name) {
        return Some(format!(
            "'{name}' takes a single value, a second one makes it invalid: use set"
        ));
    }
    None
}

fn checked_header_name(stage: HeaderStage, op: HeaderOp, name: &str, problems: &mut Vec<String>) -> Option<HeaderName> {
    let Ok(header) = HeaderName::from_bytes(name.as_bytes()) else {
        problems.push(format!("invalid header name '{name}'"));
        return None;
    };
    if let Some(violation) = header_rule_violation(stage, op, &header) {
        problems.push(violation);
        return None;
    }
    Some(header)
}

/// The values of a `set` or `append`; with `templated`, values naming route parameters go there.
fn header_values(
    stage: HeaderStage,
    op: HeaderOp,
    pairs: &[(&str, &str)],
    params: &RouteParams,
    mut templated: Option<&mut Vec<(HeaderName, ParamTemplate)>>,
    problems: &mut Vec<String>,
) -> Box<[(HeaderName, HeaderValue)]> {
    let mut literal = Vec::new();
    for (name, value) in pairs {
        let Some(header) = checked_header_name(stage, op, name, problems) else {
            continue;
        };
        let Ok(parsed) = HeaderValue::from_str(value) else {
            problems.push(format!("invalid header value '{name}: {value}'"));
            continue;
        };
        match templated.as_deref_mut() {
            Some(templated) => match ParamTemplate::parse(value, params) {
                Ok(template) if template.has_params() => templated.push((header, template)),
                Ok(_) => literal.push((header, parsed)),
                Err(e) => problems.push(format!("header '{name}': {e}")),
            },
            None => literal.push((header, parsed)),
        }
    }
    literal.into_boxed_slice()
}

fn compile_header_stage(
    stage: HeaderStage,
    ops: &RawHeadersOps<'_>,
    params: &RouteParams,
    templates: Option<&mut HeaderTemplates>,
    problems: &mut Vec<String>,
) -> HeaderOps {
    let remove = ops
        .remove
        .iter()
        .filter_map(|name| checked_header_name(stage, HeaderOp::Remove, name, problems))
        .collect();

    let Some(templates) = templates else {
        return HeaderOps {
            remove,
            set: header_values(stage, HeaderOp::Set, &ops.set, params, None, problems),
            append: header_values(stage, HeaderOp::Append, &ops.append, params, None, problems),
        };
    };

    let mut set_templates = Vec::new();
    let mut append_templates = Vec::new();
    let set = header_values(stage, HeaderOp::Set, &ops.set, params, Some(&mut set_templates), problems);
    let append = header_values(
        stage,
        HeaderOp::Append,
        &ops.append,
        params,
        Some(&mut append_templates),
        problems,
    );
    *templates = HeaderTemplates {
        set: set_templates.into_boxed_slice(),
        append: append_templates.into_boxed_slice(),
    };
    HeaderOps { remove, set, append }
}

fn compile_headers(route: &str, raw: Option<&RawHeaderStages<'_>>, errors: &mut Vec<CompileError>) -> Option<HeaderMutations> {
    let raw = raw?;
    let params = RouteParams::from_pattern(route);
    let mut templates = HeaderTemplates::default();

    let mut stage = |stage: HeaderStage, ops: &RawHeadersOps<'_>, templates: Option<&mut HeaderTemplates>| {
        let mut problems = Vec::new();
        let compiled = compile_header_stage(stage, ops, &params, templates, &mut problems);
        errors.extend(
            problems
                .into_iter()
                .map(|problem| CompileError::new(format!("route '{route}': headers.{}: {problem}", stage.name()))),
        );
        compiled
    };

    let mutations = HeaderMutations {
        request_ingress: stage(HeaderStage::RequestIngress, &raw.request_ingress, None),
        request_upstream: stage(HeaderStage::RequestUpstream, &raw.request_upstream, Some(&mut templates)),
        response_origin: stage(HeaderStage::ResponseOrigin, &raw.response_origin, None),
        response_egress: stage(HeaderStage::ResponseEgress, &raw.response_egress, None),
        request_upstream_templates: templates,
    };

    (!mutations.is_empty()).then_some(mutations)
}

fn build_helmet_map(raw: &RawGateway, errors: &mut Vec<CompileError>) -> HashMap<String, HelmetConfig> {
    let mut map = HashMap::new();
    for rp in &raw.policies {
        if let RawPolicy::Helmet { name, config } = rp {
            match HelmetConfig::default().with_overrides(config.target, config.level) {
                Ok(cfg) => {
                    map.insert(name.to_string(), cfg);
                },
                Err(e) => errors.push(CompileError::new(format!("policy helmet '{}': {}", name, e))),
            }
        }
    }
    map
}

// ============================================================================
// POLICY RESOLUTION
// ============================================================================

fn resolve_auth(action: &RawRouteAction<RawAuthConfig>, scope: &GatewayScope) -> Result<Arc<AuthConfig>, String> {
    match action {
        RawRouteAction::Ref(name) => scope.auth.get(*name).cloned().ok_or_else(|| format!("auth policy '{}' not found", name)),
        RawRouteAction::Extends { base, overrides } => {
            let base = scope.auth.get(*base).ok_or_else(|| format!("auth policy '{}' not found", base))?;
            let mut cfg = base.as_ref().clone();
            merge_auth_override(&mut cfg, overrides)?;
            Ok(Arc::new(cfg))
        },
        RawRouteAction::Inline(config) => Ok(Arc::new(build_auth_from_raw(config)?)),
        RawRouteAction::Off => Err("auth is off".into()),
    }
}

/// `off` keeps only the headers sent on every response (`X-Content-Type-Options`).
fn resolve_helmet(action: &RawRouteAction<RawHelmetConfig>, scope: &GatewayScope) -> Result<HelmetConfig, String> {
    match action {
        RawRouteAction::Ref(name) => {
            scope.helmet.get(*name).copied().ok_or_else(|| format!("helmet policy '{}' not found", name))
        },
        RawRouteAction::Extends { base, overrides } => {
            let base = scope.helmet.get(*base).ok_or_else(|| format!("helmet policy '{}' not found", base))?;
            base.with_overrides(overrides.target, overrides.level)
        },
        RawRouteAction::Inline(config) => HelmetConfig::default().with_overrides(config.target, config.level),
        RawRouteAction::Off => Ok(HelmetConfig::new(HelmetTarget::default(), HelmetLevel::Disabled)),
    }
}

fn resolve_waf(action: &RawRouteAction<RawWafConfig>, scope: &GatewayScope) -> Result<Arc<WafConfig>, String> {
    match action {
        RawRouteAction::Ref(name) => scope.waf.get(*name).cloned().ok_or_else(|| format!("waf policy '{}' not found", name)),
        RawRouteAction::Extends { base, overrides } => {
            let base = scope.waf.get(*base).ok_or_else(|| format!("waf policy '{}' not found", base))?;
            let mut cfg = base.as_ref().clone();
            merge_waf_override(&mut cfg, overrides)?;
            Ok(Arc::new(cfg))
        },
        RawRouteAction::Inline(config) => Ok(Arc::new(build_waf_from_raw(config)?)),
        RawRouteAction::Off => Err("waf is off".into()),
    }
}

fn resolve_cors(action: &RawRouteAction<RawCorsConfig>, scope: &GatewayScope) -> Result<Arc<CorsConfig>, String> {
    match action {
        RawRouteAction::Ref(name) => scope.cors.get(*name).cloned().ok_or_else(|| format!("cors policy '{}' not found", name)),
        RawRouteAction::Extends { base, overrides } => {
            let base = scope.cors.get(*base).ok_or_else(|| format!("cors policy '{}' not found", base))?;
            let mut cfg = base.as_ref().clone();
            merge_cors_override(&mut cfg, overrides);
            Ok(Arc::new(cfg))
        },
        RawRouteAction::Inline(config) => Ok(Arc::new(build_cors_from_raw(config)?)),
        RawRouteAction::Off => Err("cors is off".into()),
    }
}

/// Stable identity of a limiter policy instance. It only changes when the policy itself
/// changes, so a reload keeps the counters of untouched policies.
/// Identity of a limiter policy instance: the same on every replica and every build for the
/// same origin and settings, so counters can be shared between replicas.
fn limiter_scope(origin: &str, cfg: &LimiterConfig) -> u64 {
    use sha2::{Digest, Sha256};

    let settings = format!(
        "{origin}|{}|{}|{}|{:?}|{:?}",
        cfg.rate.requests,
        cfg.rate.per.as_millis(),
        cfg.burst,
        cfg.algorithm,
        cfg.identifier
    );
    let digest = Sha256::digest(settings.as_bytes());
    u64::from_le_bytes(digest[..8].try_into().unwrap_or_default())
}

fn resolve_limiter(
    action: &RawRouteAction<RawLimiterConfig>,
    scope: &GatewayScope,
    route: &str,
) -> Result<Arc<LimiterConfig>, String> {
    match action {
        RawRouteAction::Ref(name) => {
            scope.limiter.get(*name).cloned().ok_or_else(|| format!("limiter policy '{}' not found", name))
        },
        RawRouteAction::Extends { base, overrides } => {
            let base = scope.limiter.get(*base).ok_or_else(|| format!("limiter policy '{}' not found", base))?;
            let mut cfg = base.as_ref().clone();
            merge_limiter_override(&mut cfg, overrides)?;
            cfg.scope = limiter_scope(&format!("route:{route}:extends"), &cfg);
            Ok(Arc::new(cfg))
        },
        RawRouteAction::Inline(config) => {
            let mut cfg = build_limiter_from_raw(config)?;
            cfg.scope = limiter_scope(&format!("route:{route}"), &cfg);
            Ok(Arc::new(cfg))
        },
        RawRouteAction::Off => Err("limiter is off".into()),
    }
}

// ============================================================================
// POLICY BUILDERS (from RawPolicy fields)
// ============================================================================

/// Compiles `exclude_paths` glob patterns, naming the offending pattern on error.
fn compile_exclude_patterns(patterns: &[&str], context: &str) -> Result<PathMatcherSet, String> {
    let compiled = patterns
        .iter()
        .map(|p| GlobPattern::compile(*p).map_err(|e| format!("{context}: invalid exclude_paths pattern '{p}': {e}")))
        .collect::<Result<Box<[GlobPattern]>, String>>()?;

    Ok(PathMatcherSet::from_patterns(&compiled))
}

/// Bytes of an HMAC key: base64 unless the key names another format.
fn secret_key_bytes(key: &RawSecretValue) -> Result<Vec<u8>, String> {
    key.bytes(SecretFormat::Base64)
}

fn audience_list(audiences: &[&str]) -> Vec<ImmerStr> {
    audiences.iter().copied().map(ImmerStr::from).collect()
}

const AUDIENCE_DEPRECATED: &str = "'audience' is deprecated, use audiences = [\"…\"]";

/// Whether a route's auth action sets its audiences with the deprecated `audience` field.
fn uses_legacy_audience(action: &RawRouteAction<RawAuthConfig>) -> bool {
    match action {
        RawRouteAction::Extends { overrides, .. } => overrides.audience_legacy,
        RawRouteAction::Inline(config) => config.audience_legacy,
        RawRouteAction::Ref(_) | RawRouteAction::Off => false,
    }
}

fn dpop_policy(raw: &str) -> Result<DpopPolicy, String> {
    raw.parse()
        .map_err(|_| format!("auth: invalid dpop_proof \"{raw}\", expected \"auto\", \"required\" or \"disabled\""))
}

fn build_auth_from_raw(raw: &RawAuthConfig) -> Result<AuthConfig, String> {
    let issuer = raw.issuer.ok_or_else(|| "auth: issuer is required".to_string())?;
    if raw.audiences.is_empty() {
        return Err("auth: audiences is required".to_string());
    }

    let validator = JwtValidatorConfig::new(issuer).with_audiences(audience_list(&raw.audiences));

    let dpop_policy = raw.dpop_proof.map(dpop_policy).transpose()?.unwrap_or_default();

    let (auth_mode, key_cache_ttl) = match raw.mode.as_ref() {
        Some(RawAuthMode::Jwks { uri, algorithms, ttl }) => {
            let algs = algorithms
                .iter()
                .map(|a| Algorithm::from_str(a).map_err(|_| format!("auth: unknown algorithm \"{a}\"")))
                .collect::<Result<Vec<_>, _>>()?;
            let uri = uri.as_deref().map(str::to_owned).unwrap_or_else(|| format!("{}/.well-known/jwks.json", issuer));

            (AuthMode::new_jwks(uri, algs.into_boxed_slice()), *ttl)
        },
        Some(RawAuthMode::Oidc { discovery_url, ttl }) => {
            let url = discovery_url
                .as_deref()
                .map(str::to_owned)
                .unwrap_or_else(|| format!("{}/.well-known/openid-configuration", issuer));

            (AuthMode::new_oidc(url), *ttl)
        },
        Some(RawAuthMode::Static { secret_key, alg }) => {
            let key_bytes = secret_key_bytes(secret_key)?;

            let alg = HmacAlg::from_str(alg).map_err(|_| format!("unsupported HMAC algorithm: {alg}"))?;

            (AuthMode::new_static(&key_bytes, alg), None)
        },
        None => {
            let discovery_url = format!("{}/.well-known/openid-configuration", issuer);
            (AuthMode::new_oidc(discovery_url), None)
        },
    };

    let mut inner_config = InnerAuthConfig::new(validator, auth_mode)
        .with_dpop_policy(dpop_policy)
        .with_key_cache_ttl(key_cache_ttl);

    let refresh_enabled = raw.refresh.as_ref().is_some_and(|r| r.enabled.unwrap_or(true));
    if let Some(client_id) = raw.client_id {
        let mut oauth_client = OAuthClientConfig::new(client_id);
        if let Some(secret) = raw.client_secret.as_ref() {
            oauth_client = oauth_client.with_secret(secret.resolve().map_err(|e| format!("auth: client_secret: {e}"))?);
        }
        if let Some(endpoint) = raw.refresh.as_ref().and_then(|r| r.endpoint) {
            oauth_client = oauth_client.with_token_endpoint(endpoint);
        } else if !matches!(raw.mode, None | Some(RawAuthMode::Oidc { .. })) {
            oauth_client = oauth_client.with_discovery_url(format!("{issuer}/.well-known/openid-configuration"));
        }
        if refresh_enabled {
            oauth_client = oauth_client.enable_refresh_flow();
        }
        inner_config = inner_config.with_oauth_client(oauth_client);
    } else if refresh_enabled {
        return Err("auth: refresh requires client_id".to_string());
    }

    let inject = raw.refresh.as_ref().and_then(|r| r.inject.as_ref());
    let inject_access_token_into = compile_inject(inject.map(|i| i.access_token.as_slice()).unwrap_or_default())?;
    let inject_refresh_token_into = compile_inject(inject.map(|i| i.refresh_token.as_slice()).unwrap_or_default())?;

    let refresh_sources = match raw.refresh.as_ref() {
        Some(refresh) => Some(refresh.sources.as_ref().map_or(Ok(TokenSource::refresh()), compile_token_source)?),
        None => None,
    };

    // Compile skip_patterns from exclude_paths
    let skip_patterns = if raw.exclude_paths.is_empty() {
        None
    } else {
        Some(compile_exclude_patterns(&raw.exclude_paths, "auth")?)
    };

    let sources = match raw.sources.as_ref() {
        Some(sources) => sources.iter().map(compile_token_source).collect::<Result<_, _>>()?,
        None => TokenSource::defaults(),
    };
    let dpop_source = (!inner_config.dpop_policy.is_disabled()).then(TokenSource::dpop);
    let dpop_refresh_header = compile_dpop_refresh_header(raw.refresh.as_ref())?;

    let mut config = AuthConfig {
        client: inner_config,
        sources,
        refresh_sources,
        dpop_source,
        dpop_refresh_header,
        inject_access_token_into,
        inject_refresh_token_into,
        access_mirrors: Box::new([]),
        refresh_mirror: None,
        token_ttl: None,
        refresh_token_ttl: None,
        skip_patterns,
    };
    config.prepare()?;

    Ok(config)
}

fn build_waf_from_raw(raw: &RawWafConfig) -> Result<WafConfig, String> {
    let mut cfg = WafConfig::default();
    if let Some(mode) = raw.mode {
        cfg.mode = WafMode::from_str(mode).map_err(|_| {
            format!(
                "invalid waf mode '{}', expected one of: detection_only, block, blocking",
                mode
            )
        })?
    }
    if let Some(size) = raw.max_body_size {
        cfg.max_body_size = size;
    }
    if let Some(threshold) = raw.anomaly_threshold {
        cfg.anomaly_threshold = threshold;
    }
    if !raw.exclude_paths.is_empty() {
        cfg.skip_patterns = Some(compile_exclude_patterns(&raw.exclude_paths, "waf")?);
    }

    cfg.compiled = compile_waf_rules(&raw.rules);
    // cfg.compiled = Arc::new(WafPhasesTable::compile(&cfg.rules));
    Ok(cfg)
}

fn build_cors_from_raw(raw: &RawCorsConfig) -> Result<CorsConfig, String> {
    let allow_origins = AllowedOrigins::try_from(raw.allow_origins.clone()).map_err(|e| e.to_string())?;
    let allow_credentials = raw.allow_credentials.unwrap_or(false);
    let max_age = raw.max_age;

    let allow_methods = if raw.allow_methods.is_empty() {
        None
    } else {
        Some(
            raw.allow_methods
                .join(", ")
                .parse::<HeaderValue>()
                .map_err(|_| "invalid allow_methods header value".to_string())?,
        )
    };

    let allow_headers = if raw.allow_headers.is_empty() {
        None
    } else {
        Some(
            raw.allow_headers
                .join(", ")
                .parse::<HeaderValue>()
                .map_err(|_| "invalid allow_headers header value".to_string())?,
        )
    };

    let allow_expose_headers = if raw.expose_headers.is_empty() {
        None
    } else {
        Some(
            raw.expose_headers
                .join(", ")
                .parse::<HeaderValue>()
                .map_err(|_| "invalid expose_headers header value".to_string())?,
        )
    };

    let allow_max_age = max_age.map(|secs| HeaderValue::from(secs.as_secs()));

    Ok(CorsConfig {
        allow_origins,
        allow_credentials,
        max_age,
        allow_methods,
        allow_headers,
        allow_expose_headers,
        allow_max_age,
    })
}

fn build_limiter_from_raw(raw: &RawLimiterConfig) -> Result<LimiterConfig, String> {
    let mut cfg = LimiterConfig::default();
    if let Some(rate) = raw.rate {
        cfg.rate = LimiterRate::from(rate);
    }
    if let Some(burst) = raw.burst {
        cfg.burst = burst;
    }
    if let Some(algo) = raw.strategy {
        cfg.algorithm = RateLimitAlgorithm::from_str(algo).map_err(|a| a.to_string())?;
    }
    if let Some(id) = raw.identifier {
        cfg.identifier = LimiterIdentifier::from_str(id).map_err(|a| a.to_string())?;
    }
    if !raw.exclude_paths.is_empty() {
        cfg.skip_patterns = Some(compile_exclude_patterns(&raw.exclude_paths, "limiter")?);
    }
    if let Some(seed) = raw.key_seed.as_ref() {
        let seed = seed.bytes(SecretFormat::Utf8).map_err(|e| format!("limiter: key_seed: {e}"))?;
        cfg.key_hasher = crate::middlewares::limiter::KeyHasher::shared(&seed);
    }

    Ok(cfg)
}

// ============================================================================
// AUTH merge (route-level overrides)
// ============================================================================

fn merge_auth_override(cfg: &mut AuthConfig, overrides: &RawAuthConfig) -> Result<(), String> {
    if let Some(issuer) = overrides.issuer {
        cfg.client.validator.set_issuers(vec![ImmerStr::from(issuer)]);
    }
    if !overrides.audiences.is_empty() {
        cfg.client.validator.set_audiences(audience_list(&overrides.audiences));
    }
    if let Some(dpop) = overrides.dpop_proof {
        cfg.client.dpop_policy = dpop_policy(dpop)?;
    }
    if let Some(ref mode) = overrides.mode {
        cfg.client.auth_mode = match mode {
            RawAuthMode::Jwks { uri, algorithms, ttl } => {
                let algs = algorithms
                    .iter()
                    .map(|a| Algorithm::from_str(a).map_err(|_| format!("auth: unknown algorithm \"{a}\"")))
                    .collect::<Result<Vec<_>, _>>()?;
                let uri_str = uri.as_deref().unwrap_or("");
                cfg.client.key_cache_ttl = *ttl;
                AuthMode::new_jwks(uri_str.to_string(), algs.into_boxed_slice())
            },
            RawAuthMode::Oidc { discovery_url, ttl } => {
                let url = discovery_url.as_deref().unwrap_or("");
                cfg.client.key_cache_ttl = *ttl;
                AuthMode::new_oidc(url.to_owned())
            },
            RawAuthMode::Static { secret_key, alg } => {
                let key_bytes = secret_key_bytes(secret_key)?;

                let alg = HmacAlg::from_str(alg).map_err(|_| format!("unsupported HMAC algorithm: {alg}"))?;

                AuthMode::new_static(&key_bytes, alg)
            },
        };
    }
    if let Some(ref sources) = overrides.sources {
        cfg.sources = sources.iter().map(compile_token_source).collect::<Result<_, _>>()?;
    }
    if let Some(ref refresh) = overrides.refresh {
        if let Some(ref sources) = refresh.sources {
            cfg.refresh_sources = Some(compile_token_source(sources)?);
        }
        if refresh.dpop_header.is_some() {
            cfg.dpop_refresh_header = compile_dpop_refresh_header(Some(refresh))?;
        }
        if let Some(ref inject) = refresh.inject {
            if !inject.access_token.is_empty() {
                cfg.inject_access_token_into = compile_inject(&inject.access_token)?;
            }
            if !inject.refresh_token.is_empty() {
                cfg.inject_refresh_token_into = compile_inject(&inject.refresh_token)?;
            }
        }
    }
    if !overrides.exclude_paths.is_empty() {
        cfg.skip_patterns = Some(compile_exclude_patterns(&overrides.exclude_paths, "auth override")?);
    }

    cfg.prepare()
}

fn compile_dpop_refresh_header(refresh: Option<&RawRefreshConfig>) -> Result<HeaderName, String> {
    match refresh.and_then(|r| r.dpop_header) {
        Some(name) => {
            HeaderName::from_bytes(name.as_bytes()).map_err(|e| format!("auth: invalid refresh dpop_header '{name}': {e}"))
        },
        None => Ok(crate::middlewares::auth::DEFAULT_DPOP_REFRESH_HEADER),
    }
}

fn compile_token_source(raw: &RawTokenSource) -> Result<TokenSource, String> {
    Ok(match raw {
        RawTokenSource::Header { name, prefix } => {
            TokenSource::header(name, *prefix).map_err(|e| format!("auth: invalid header name '{name}': {e}"))?
        },
        RawTokenSource::Cookie { name, prefix } => TokenSource::Cookie {
            name: name.to_string(),
            prefix: prefix.map(|s| s.to_string()),
        },
        RawTokenSource::QueryParam { name, prefix } => TokenSource::QueryParam {
            name: name.to_string(),
            prefix: prefix.map(|s| s.to_string()),
        },
    })
}

/// Destinations of a refreshed token: without any, it goes back the way it came.
fn compile_inject(raw: &[RawInjectTarget]) -> Result<crate::middlewares::auth::Inject, String> {
    use crate::middlewares::auth::Inject;

    if raw.is_empty() {
        return Ok(Inject::Mirror);
    }

    Ok(Inject::To(raw.iter().map(compile_inject_target).collect::<Result<_, _>>()?))
}

fn compile_inject_target(raw: &RawInjectTarget) -> Result<crate::middlewares::auth::TokenDestination, String> {
    use crate::middlewares::auth::TokenDestination;
    use ophan_net::http::cookies::SameSite;

    match raw {
        RawInjectTarget::Header { name, prefix } => {
            let header = HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("inject: invalid header name '{name}'"))?;
            let prefix = prefix.map(str::trim).filter(|p| !p.is_empty());
            if let Some(scheme) = prefix
                && !scheme.bytes().all(is_token_char)
            {
                return Err(format!(
                    "inject: header '{name}': prefix \"{scheme}\" must be an authentication scheme, such as \"Bearer\""
                ));
            }
            Ok(TokenDestination::Header { name: header, prefix: prefix.map(str::to_owned) })
        },
        RawInjectTarget::Cookie(cookie) => {
            if cookie.name.is_empty() {
                return Err("inject: cookie needs a name".to_string());
            }
            if let Some(prefix) = cookie.prefix
                && !prefix.bytes().all(is_cookie_octet)
            {
                return Err(format!(
                    "inject: cookie '{}': prefix \"{prefix}\" has characters a cookie value cannot carry (spaces, quotes, ',', ';' or '\\')",
                    cookie.name
                ));
            }
            let same_site = match cookie.same_site.map(str::to_ascii_lowercase).as_deref() {
                None | Some("strict") => SameSite::Strict,
                Some("lax") => SameSite::Lax,
                Some("none") => SameSite::None,
                Some(_) => {
                    return Err(format!(
                        "inject: cookie '{}': same_site must be \"Strict\", \"Lax\" or \"None\"",
                        cookie.name
                    ));
                },
            };
            let secure = cookie.secure.unwrap_or(true);
            if same_site == SameSite::None && !secure {
                return Err(format!(
                    "inject: cookie '{}': same_site = \"None\" requires secure = true",
                    cookie.name
                ));
            }
            let path = cookie.path.unwrap_or("/");
            let domain = cookie.domain.map(|domain| compile_cookie_domain(cookie.name, domain)).transpose()?;

            if cookie.name.starts_with("__Host-") && (!secure || path != "/" || domain.is_some()) {
                return Err(format!(
                    "inject: cookie '{}': a __Host- cookie needs secure = true and path = \"/\", and no domain",
                    cookie.name
                ));
            }
            if cookie.name.starts_with("__Secure-") && !secure {
                return Err(format!(
                    "inject: cookie '{}': a __Secure- cookie needs secure = true",
                    cookie.name
                ));
            }

            Ok(TokenDestination::Cookie {
                name: cookie.name.to_string(),
                prefix: cookie.prefix.filter(|p| !p.is_empty()).map(str::to_owned),
                path: path.to_string(),
                domain,
                secure,
                http_only: cookie.http_only.unwrap_or(true),
                same_site,
            })
        },
    }
}

/// RFC 9110 §5.6.2 `tchar`: the characters of an authentication scheme.
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// RFC 6265 §4.1.1 `cookie-octet`: what a cookie value may carry without quoting.
fn is_cookie_octet(b: u8) -> bool {
    matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E)
}

/// The `Domain` of an inject cookie: a host name, without the leading dot browsers ignore.
fn compile_cookie_domain(cookie: &str, domain: &str) -> Result<String, String> {
    let host = domain.strip_prefix('.').unwrap_or(domain).to_ascii_lowercase();
    let valid = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });

    if !valid {
        return Err(format!("inject: cookie '{cookie}': invalid domain \"{domain}\""));
    }

    Ok(host)
}

fn compile_waf_rules(_raw: &[RawWafRule]) -> Arc<CompiledWafRules> {
    // raw.iter()
    //     .map(|r| WafRule {
    //         id: r.name.to_string(),
    //         phase: match r.phase {
    //             "request_headers" => WafPhase::RequestHeaders,
    //             "request_body" => WafPhase::RequestBody,
    //             "response_headers" => WafPhase::ResponseHeaders,
    //             "response_body" => WafPhase::ResponseBody,
    //             _ => WafPhase::RequestBody,
    //         },
    //         condition: if r.when.is_empty() {
    //             WafCondition::BodyContains(vec![])
    //         } else {
    //             WafCondition::BodyContains(vec![r.when.to_string()])
    //         },
    //         action: match r.action {
    //             "log" => WafAction::Log,
    //             "block" => WafAction::Block,
    //             "allow" => WafAction::Allow,
    //             _ => WafAction::Block,
    //         },
    //         score: r.score.unwrap_or(0),
    //     })
    //     .collect()

    Arc::new(CompiledWafRules::default())
}

// ============================================================================
// WAF merge (route-level overrides)
// ============================================================================

fn merge_waf_override(cfg: &mut WafConfig, overrides: &RawWafConfig) -> Result<(), String> {
    if let Some(v) = overrides.mode {
        cfg.mode = match v {
            "detection_only" => WafMode::DetectionOnly,
            "block" | "blocking" => WafMode::Blocking,
            _ => cfg.mode, // keep existing mode for invalid values
        };
    }
    if let Some(size) = overrides.max_body_size {
        cfg.max_body_size = size;
    }
    if let Some(v) = overrides.anomaly_threshold {
        cfg.anomaly_threshold = v;
    }
    if !overrides.exclude_paths.is_empty() {
        cfg.skip_patterns = Some(compile_exclude_patterns(&overrides.exclude_paths, "waf override")?);
    }
    if !overrides.rules.is_empty() {
        cfg.compiled = compile_waf_rules(&overrides.rules);
    }

    Ok(())
}

// ============================================================================
// CORS merge (route-level overrides)
// ============================================================================

fn merge_cors_override(cfg: &mut CorsConfig, overrides: &RawCorsConfig) {
    if !overrides.allow_origins.is_empty() {
        cfg.allow_origins = AllowedOrigins::try_from(overrides.allow_origins.clone()).expect("invalid cors origin");
    }
    if let Some(v) = overrides.allow_credentials {
        cfg.allow_credentials = v;
    }
    if let Some(max_age) = overrides.max_age {
        // validate if max_age is safe limit
        // see https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Access-Control-Max-Age
        if max_age.as_secs() <= CORS_MAX_AGE_LIMIT_SEC as u64 {
            let max_age_value = max_age.as_secs();
            cfg.allow_max_age = Some(HeaderValue::from(max_age_value));

            cfg.max_age = Some(max_age);
        }
    }
    if !overrides.allow_methods.is_empty() {
        cfg.allow_methods = Some(overrides.allow_methods.join(", ").parse::<HeaderValue>().expect("valid header value"));
    }
    if !overrides.allow_headers.is_empty() {
        cfg.allow_headers = Some(overrides.allow_headers.join(", ").parse::<HeaderValue>().expect("valid header value"));
    }
    if !overrides.expose_headers.is_empty() {
        cfg.allow_expose_headers = Some(overrides.expose_headers.join(", ").parse::<HeaderValue>().expect("valid header value"));
    }
}

// ============================================================================
// LIMITER merge (route-level overrides)
// ============================================================================

fn merge_limiter_override(cfg: &mut LimiterConfig, overrides: &RawLimiterConfig) -> Result<(), String> {
    if let Some(rate) = overrides.rate {
        cfg.rate = LimiterRate::from(rate);
    }
    if let Some(v) = overrides.burst {
        cfg.burst = v;
    }
    if let Some(v) = overrides.strategy {
        cfg.algorithm = RateLimitAlgorithm::from_str(v).map_err(|e| e.to_string())?;
    }
    if let Some(v) = overrides.identifier {
        cfg.identifier = LimiterIdentifier::from_str(v).map_err(|e| e.to_string())?;
    }
    if overrides.key_seed.is_some() {
        return Err("limiter: key_seed is set on the policy, not on a route".into());
    }
    if !overrides.exclude_paths.is_empty() {
        cfg.skip_patterns = Some(compile_exclude_patterns(&overrides.exclude_paths, "limiter override")?);
    }

    Ok(())
}

// ============================================================================
// LISTENER ACCESS (firewall + trusted proxies)
// ============================================================================

type ListenerAccess = (
    Option<Arc<ListenerFirewall>>,
    Option<Arc<ListenerXdp>>,
    Option<Arc<TrustedProxies>>,
);

fn compile_listener_access(raw: &RawListener, address: &ListenerAddress, errors: &mut Vec<CompileError>) -> ListenerAccess {
    let name = raw.name;
    let legacy = raw.network_policy.as_ref();

    if legacy.is_some() && (raw.firewall.is_some() || raw.trusted_proxies.is_some()) {
        errors.push(CompileError::new(format!(
            "listener '{name}': network_policy cannot be combined with firewall or trusted_proxies"
        )));
        return (None, None, None);
    }

    let (firewall, trusted) = match legacy {
        None => (raw.firewall.clone(), raw.trusted_proxies.clone()),
        Some(policy) => {
            errors.push(CompileError::warning(format!(
                "listener '{name}': network_policy is deprecated, use `firewall` and `trusted_proxies`"
            )));
            legacy_listener_access(policy)
        },
    };

    let is_unix = !matches!(address, ListenerAddress::Tcp(_));

    let mut xdp = None;
    let firewall = firewall.and_then(|fw| {
        if is_unix {
            errors.push(CompileError::new(format!(
                "listener '{name}': firewall does not apply to unix sockets, restrict access with `permissions`"
            )));
            return None;
        }

        let allow = parse_ip_ranges(name, "firewall.allow", &fw.allow, errors);
        let deny = parse_ip_ranges(name, "firewall.deny", &fw.deny, errors);

        if let ListenerAddress::Tcp(addr) = address {
            xdp = compile_listener_xdp(name, &fw.ifaces, addr.port(), &allow, &deny, errors);
        }

        Some(Arc::new(ListenerFirewall::new(&allow, &deny)))
    });

    let trusted = match trusted {
        Some(tp) => compile_trusted_proxies(name, &tp, is_unix, errors),
        None if is_unix => {
            errors.push(CompileError::new(format!(
                "listener '{name}': unix sockets have no client address, `trusted_proxies.real_ip_header` is required"
            )));
            None
        },
        None => None,
    };

    (firewall, xdp, trusted)
}

/// Longest interface name the kernel accepts (`IFNAMSIZ` minus the terminating nul).
const MAX_IFACE_LEN: usize = 15;

fn compile_listener_xdp(
    name: &str,
    ifaces: &[&str],
    port: u16,
    allow: &[IpNet],
    deny: &[IpNet],
    errors: &mut Vec<CompileError>,
) -> Option<Arc<ListenerXdp>> {
    if ifaces.is_empty() {
        return None;
    }

    let mut names: Vec<ImmerStr> = Vec::with_capacity(ifaces.len());
    for iface in ifaces {
        let valid = !iface.is_empty()
            && iface.len() <= MAX_IFACE_LEN
            && !iface.bytes().any(|b| b == b'/' || b == b':' || b.is_ascii_whitespace());

        if !valid {
            errors.push(CompileError::new(format!(
                "listener '{name}': firewall.iface '{iface}' is not a valid network interface name"
            )));
        } else if !names.iter().any(|n| n.as_str() == *iface) {
            names.push((*iface).into());
        }
    }

    if allow.is_empty() && deny.is_empty() {
        errors.push(CompileError::warning(format!(
            "listener '{name}': firewall.iface has no allow or deny rules to enforce, XDP is not attached"
        )));
        return None;
    }

    if !cfg!(target_os = "linux") {
        errors.push(CompileError::warning(format!(
            "listener '{name}': firewall.iface needs Linux (XDP), the firewall runs in software"
        )));
    } else if !cfg!(feature = "xdp") {
        errors.push(CompileError::warning(format!(
            "listener '{name}': firewall.iface needs a build with XDP support (feature `xdp`), the firewall runs in software"
        )));
    }

    (!names.is_empty()).then(|| {
        Arc::new(ListenerXdp {
            ifaces: names.into_boxed_slice(),
            rules: XdpPortRules { port, allow: allow.into(), deny: deny.into() },
        })
    })
}

/// The XDP program matches connections by destination port only, so every TCP listener
/// on a port enforced with XDP must carry the same firewall.
fn check_xdp_ports(listeners: &[Arc<ListenerConfig>], errors: &mut Vec<CompileError>) {
    for (i, listener) in listeners.iter().enumerate() {
        let ListenerAddress::Tcp(addr) = listener.address else {
            continue;
        };

        for other in &listeners[i + 1..] {
            let ListenerAddress::Tcp(other_addr) = other.address else {
                continue;
            };

            if addr.port() == other_addr.port() && (listener.xdp.is_some() || other.xdp.is_some()) && listener.xdp != other.xdp {
                errors.push(CompileError::new(format!(
                    "listeners '{}' and '{}' share port {}: XDP filters by port, give both the same firewall (allow, deny and iface)",
                    listener.name,
                    other.name,
                    addr.port()
                )));
            }
        }
    }
}

fn compile_trusted_proxies(
    name: &str,
    raw: &RawTrustedProxies,
    is_unix: bool,
    errors: &mut Vec<CompileError>,
) -> Option<Arc<TrustedProxies>> {
    let allowed_ips = parse_ip_ranges(name, "trusted_proxies.allowed_ips", &raw.allowed_ips, errors);

    if allowed_ips.iter().any(|net| net.prefix() == 0) {
        errors.push(CompileError::new(format!(
            "listener '{name}': trusted_proxies.allowed_ips cannot contain 0.0.0.0/0 or ::/0, anyone could forge the client address"
        )));
    }

    let real_ip_header = match raw.real_ip_header.map(HeaderName::from_str) {
        None => None,
        Some(Ok(header)) => Some(header),
        Some(Err(_)) => {
            errors.push(CompileError::new(format!(
                "listener '{name}': invalid trusted_proxies.real_ip_header '{}'",
                raw.real_ip_header.unwrap_or_default()
            )));
            None
        },
    };

    let required_header = raw.require_header.as_ref().and_then(|required| compile_required_header(name, required, errors));

    let on_untrusted = match raw.on_untrusted.map(OnUntrusted::try_from) {
        None => OnUntrusted::default(),
        Some(Ok(mode)) => mode,
        Some(Err(e)) => {
            errors.push(CompileError::new(format!("listener '{name}': {e}")));
            OnUntrusted::default()
        },
    };

    if is_unix {
        if !allowed_ips.is_empty() || raw.on_untrusted.is_some() {
            errors.push(CompileError::new(format!(
                "listener '{name}': unix sockets have no peer address, only `real_ip_header` applies"
            )));
        }
        if raw.real_ip_header.is_none() {
            errors.push(CompileError::new(format!(
                "listener '{name}': unix sockets have no client address, `trusted_proxies.real_ip_header` is required"
            )));
        }
    } else {
        if allowed_ips.is_empty() && raw.real_ip_header.is_some() {
            errors.push(CompileError::new(format!(
                "listener '{name}': trusted_proxies.real_ip_header needs allowed_ips, the header is only read from those proxies"
            )));
        }
        if allowed_ips.is_empty() && on_untrusted == OnUntrusted::Reject {
            errors.push(CompileError::new(format!(
                "listener '{name}': on_untrusted = \"reject\" needs allowed_ips, otherwise every connection is rejected"
            )));
        }
        if allowed_ips.is_empty() && raw.require_header.is_some() {
            errors.push(CompileError::new(format!(
                "listener '{name}': trusted_proxies.require_header needs allowed_ips, it is only checked on requests from those proxies"
            )));
        }
    }

    let trusted_proxies = TrustedProxies::new(&allowed_ips, real_ip_header, on_untrusted);

    Some(Arc::new(match required_header {
        Some(required) => trusted_proxies.with_required_header(required),
        None => trusted_proxies,
    }))
}

fn compile_required_header(name: &str, raw: &RawRequiredHeader, errors: &mut Vec<CompileError>) -> Option<RequiredHeader> {
    let header = match raw.name.map(HeaderName::from_str) {
        Some(Ok(header)) => Some(header),
        Some(Err(_)) => {
            errors.push(CompileError::new(format!(
                "listener '{name}': invalid trusted_proxies.require_header name '{}'",
                raw.name.unwrap_or_default()
            )));
            None
        },
        None => {
            errors.push(CompileError::new(format!(
                "listener '{name}': trusted_proxies.require_header needs a name"
            )));
            None
        },
    };

    let value = match raw.value.as_ref().map(RawSecretValue::resolve) {
        Some(Ok(value)) => match HeaderValue::from_str(&value) {
            Ok(value) => Some(value),
            Err(_) => {
                errors.push(CompileError::new(format!(
                    "listener '{name}': trusted_proxies.require_header value must be a valid header value"
                )));
                None
            },
        },
        Some(Err(e)) => {
            errors.push(CompileError::new(format!(
                "listener '{name}': trusted_proxies.require_header value: {e}"
            )));
            None
        },
        None => {
            errors.push(CompileError::new(format!(
                "listener '{name}': trusted_proxies.require_header needs a value"
            )));
            None
        },
    };

    Some(RequiredHeader::new(header?, value?))
}

/// Maps the deprecated `network_policy` block onto `firewall` and `trusted_proxies`.
fn legacy_listener_access<'a>(policy: &RawNetworkPolicy<'a>) -> (Option<RawFirewall<'a>>, Option<RawTrustedProxies<'a>>) {
    let firewall = (!policy.allowed_ip_ranges.is_empty() || !policy.blocked_ip_ranges.is_empty()).then(|| RawFirewall {
        allow: policy.allowed_ip_ranges.clone(),
        deny: policy.blocked_ip_ranges.clone(),
        ifaces: Vec::new(),
    });

    let trusted = policy.proxy_allowed_ips.as_ref().map(|proxies| RawTrustedProxies {
        allowed_ips: proxies.clone(),
        real_ip_header: Some(policy.real_ip_header.unwrap_or("X-Forwarded-For")),
        on_untrusted: policy.policy.map(|mode| if mode.eq_ignore_ascii_case("deny") { "reject" } else { mode }),
        require_header: None,
    });

    (firewall, trusted)
}

fn parse_ip_ranges(name: &str, field: &str, ranges: &[&str], errors: &mut Vec<CompileError>) -> Vec<IpNet> {
    ranges
        .iter()
        .filter_map(|range| match range.parse::<IpNet>() {
            Ok(net) => Some(net),
            Err(e) => {
                errors.push(CompileError::new(format!("listener '{name}': {field} '{range}': {e}")));
                None
            },
        })
        .collect()
}

/// Mode of a unix socket without `permissions`: only the user ophan runs as may connect.
pub const DEFAULT_UNIX_SOCKET_MODE: u32 = 0o600;

/// The socket file mode is the only access control of a unix listener, so it is always set
/// explicitly instead of following the umask.
fn compile_permissions(name: &str, raw: Option<&str>, address: &ListenerAddress, errors: &mut Vec<CompileError>) -> Option<u32> {
    let raw = match raw {
        Some(raw) => raw,
        None if matches!(address, ListenerAddress::Tcp(_)) => return None,
        None => return Some(DEFAULT_UNIX_SOCKET_MODE),
    };

    if matches!(address, ListenerAddress::Tcp(_)) {
        errors.push(CompileError::new(format!(
            "listener '{name}': permissions only apply to unix sockets"
        )));
        return None;
    }

    match u32::from_str_radix(raw.trim_start_matches("0o"), 8) {
        Ok(mode) if mode <= 0o777 => Some(mode),
        _ => {
            errors.push(CompileError::new(format!(
                "listener '{name}': invalid permissions '{raw}', expected an octal mode like \"0660\""
            )));
            None
        },
    }
}

// ============================================================================
// VALIDATION
// ============================================================================

fn validate_listeners(listeners: &[Arc<ListenerConfig>], errors: &mut Vec<CompileError>) {
    let mut seen: HashSet<String> = HashSet::with_capacity(listeners.len());
    for l in listeners {
        let addr = format!("{:?}", l.address);
        if !seen.insert(addr.clone()) {
            errors.push(CompileError::new(format!("listener '{}': {} already bound", l.name, addr)));
        }
    }
}

fn validate_upstream_names(upstreams: &[Arc<UpstreamConfig>], errors: &mut Vec<CompileError>) {
    let mut seen: HashSet<&str> = HashSet::with_capacity(upstreams.len());
    for u in upstreams {
        if !seen.insert(&u.name) {
            errors.push(CompileError::new(format!("upstream '{}' defined multiple times", u.name)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn listener_from(dsl: &str) -> (Option<Arc<ListenerConfig>>, Vec<CompileError>) {
        let source = format!("listeners {{ {dsl} }}");
        let raw = crate::config::dsl::parser::parse_raw_gateway(&source).expect("valid syntax");
        let mut errors = Vec::new();
        let listener = compile_listener(&raw.listeners[0], &mut errors);
        (listener, errors)
    }

    fn fatal(errors: &[CompileError]) -> Vec<&str> {
        errors.iter().filter(|e| !e.warning).map(|e| e.message.as_str()).collect()
    }

    fn gateway_from(routes: &str) -> (Option<GatewayConfig>, Vec<CompileError>) {
        let source = format!(
            r#"name = "gw"
            listeners {{ listener "http" {{ address = "127.0.0.1:8080" }} }}
            upstreams {{
                upstream "api" {{ static_servers = ["127.0.0.1:3000"] }}
                upstream "users" {{ static_servers = ["127.0.0.1:3001"] }}
            }}
            routes {{ {routes} }}
            policy limiter "default" {{ rate = 10/s identifier = "ip" }}
            policy cors "web" {{ allow_origins = ["app.example.com"] }}"#
        );
        let raw = crate::config::dsl::parser::parse_raw_gateway(&source).expect("valid syntax");
        let mut errors = Vec::new();
        let gateway = compile_gateway(&raw, &mut errors);
        (gateway, errors)
    }

    fn upstream_of(route: &RoutesConfig) -> &str {
        match &route.backend {
            BackendTarget::Upstream(upstream) => &upstream.name,
            BackendTarget::Static(_) => "static",
        }
    }

    fn route<'a>(gateway: &'a GatewayConfig, path: &str) -> &'a RoutesConfig {
        gateway.routes.iter().find(|r| r.path == path).unwrap_or_else(|| panic!("no route for {path}"))
    }

    fn helmet_gateway(routes: &str) -> (Option<GatewayConfig>, Vec<CompileError>) {
        let source = format!(
            r#"name = "gw"
            listeners {{ listener "http" {{ address = "127.0.0.1:8080" }} }}
            upstreams {{ upstream "api" {{ static_servers = ["127.0.0.1:3000"] }} }}
            routes {{ {routes} }}
            policy helmet "api-strict" {{ target = "api" level = "strict" }}"#
        );
        let raw = crate::config::dsl::parser::parse_raw_gateway(&source).expect("valid syntax");
        let mut errors = Vec::new();
        let gateway = compile_gateway(&raw, &mut errors);
        (gateway, errors)
    }

    #[test]
    fn route_helmet_policies_are_compiled() {
        let (gateway, errors) = helmet_gateway(
            r#"route "/ref" { backend = upstream("api") policies { helmet = "api-strict" } }
            route "/extends" { backend = upstream("api") policies { helmet extends "api-strict" { level = "standard" } } }
            route "/inline" { backend = upstream("api") policies { helmet { target = "api" } } }
            route "/off" { backend = upstream("api") policies { helmet = off } }
            route "/default" { backend = upstream("api") }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let gateway = gateway.unwrap();

        assert_eq!(
            route(&gateway, "/ref").helmet,
            Some(HelmetConfig::new(HelmetTarget::Api, HelmetLevel::Strict))
        );
        assert_eq!(
            route(&gateway, "/extends").helmet,
            Some(HelmetConfig::new(HelmetTarget::Api, HelmetLevel::Standard))
        );
        assert_eq!(
            route(&gateway, "/inline").helmet,
            Some(HelmetConfig::new(HelmetTarget::Api, HelmetLevel::Standard))
        );
        assert_eq!(route(&gateway, "/off").helmet.map(|h| h.level), Some(HelmetLevel::Disabled));
        assert_eq!(route(&gateway, "/default").helmet, None);
    }

    #[test]
    fn helmet_off_overrides_the_host_policy() {
        let (gateway, errors) = helmet_gateway(
            r#"host "example.com" {
                backend = upstream("api")
                policies { helmet = "api-strict" }
                match "/app/*" { }
                match "/raw/*" { policies { helmet = off } }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let gateway = gateway.unwrap();

        assert_eq!(route(&gateway, "/app/*").helmet.map(|h| h.level), Some(HelmetLevel::Strict));
        assert_eq!(route(&gateway, "/raw/*").helmet.map(|h| h.level), Some(HelmetLevel::Disabled));
    }

    #[test]
    fn invalid_helmet_values_are_rejected() {
        let (_, errors) = helmet_gateway(r#"route "/x" { backend = upstream("api") policies { helmet { level = "max" } } }"#);
        assert!(
            fatal(&errors).iter().any(|e| e.contains("unknown helmet level 'max'")),
            "{:?}",
            fatal(&errors)
        );

        let (_, errors) = helmet_gateway(r#"route "/x" { backend = upstream("api") policies { helmet = "missing" } }"#);
        assert!(
            fatal(&errors).iter().any(|e| e.contains("helmet policy 'missing' not found")),
            "{:?}",
            fatal(&errors)
        );
    }

    #[test]
    fn routes_use_their_compiled_helmet() {
        let (gateway, errors) = helmet_gateway(r#"route "/x" { backend = upstream("api") policies { helmet = "api-strict" } }"#);
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));

        let context = crate::state::AppContext::build(&gateway.unwrap(), None).unwrap();
        let matched = context.router.match_route(Some("localhost"), &http::Method::GET, "/x").unwrap();
        assert_eq!(
            matched.value.helmet_policy,
            Some(HelmetConfig::new(HelmetTarget::Api, HelmetLevel::Strict))
        );
    }

    #[test]
    fn host_accepts_a_string_or_an_array() {
        let (gateway, errors) = gateway_from(r#"host "example.com" { backend = upstream("api") }"#);
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        assert_eq!(&*route(&gateway.unwrap(), "/*").hosts, ["example.com".to_string()]);

        for source in [r#"routes { host "" { } }"#, r#"routes { host [] { } }"#, r#"routes { host ["a.com", " "] { } }"#] {
            assert!(crate::config::dsl::parser::parse_raw_gateway(source).is_err(), "{source}");
        }
    }

    #[test]
    fn host_without_matches_serves_every_path() {
        let (gateway, errors) = gateway_from(r#"host ["example.com", "www.example.com"] { backend = upstream("api") }"#);
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));

        let gateway = gateway.unwrap();
        assert_eq!(gateway.routes.len(), 1);
        let route = route(&gateway, "/*");
        assert_eq!(&*route.hosts, ["example.com".to_string(), "www.example.com".to_string()]);
        assert!(route.methods.is_empty(), "every method");
        assert_eq!(upstream_of(route), "api");
    }

    #[test]
    fn matches_inherit_and_override_the_host_settings() {
        let (gateway, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = upstream("api")
                policies { limiter = "default" cors = "web" }

                match "GET|POST /users" { backend = upstream("users") }
                match "/health" { policies { limiter = off } }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let gateway = gateway.unwrap();

        let users = route(&gateway, "/users");
        assert_eq!(upstream_of(users), "users");
        assert!(users.methods.contains_str("GET") && users.methods.contains_str("POST"));
        assert!(!users.methods.contains_str("DELETE"));
        assert!(users.limiter.is_some() && users.cors.is_some(), "policies are inherited");
        assert_eq!(&*users.hosts, ["example.com".to_string()]);

        let health = route(&gateway, "/health");
        assert_eq!(upstream_of(health), "api", "backend is inherited");
        assert!(health.methods.is_empty(), "no methods means every method");
        assert!(health.limiter.is_none(), "off removes the inherited limiter");
        assert!(health.cors.is_some(), "other policies are still inherited");
    }

    #[test]
    fn limiter_key_seed_and_route_overrides() {
        let raw = crate::config::dsl::parser::parse_raw_gateway(
            r#"policy limiter "shared" { rate = 10/s key_seed = "cluster-secret" }
            policy limiter "local" { rate = 10/s }"#,
        )
        .unwrap();
        let mut errors = Vec::new();
        let limiters = build_limiter_map(&raw, &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
        let shared = &limiters["shared"].key_hasher;
        assert!(matches!(shared, crate::middlewares::limiter::KeyHasher::Shared(_)));
        assert_eq!(
            shared.hash(b"user"),
            crate::middlewares::limiter::KeyHasher::shared(b"cluster-secret").hash(b"user")
        );
        assert!(matches!(
            limiters["local"].key_hasher,
            crate::middlewares::limiter::KeyHasher::Process
        ));
        assert_eq!(
            limiters["shared"].scope,
            build_limiter_map(&raw, &mut errors)["shared"].scope,
            "the scope does not depend on the process"
        );

        let (gateway, errors) = gateway_from(
            r#"path "/t" { backend = upstream("api") policies { limiter extends "default" { identifier = "token:sub" } } }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let limiter = route(gateway.as_ref().unwrap(), "/t").limiter.clone().unwrap();
        assert!(matches!(&limiter.identifier, crate::middlewares::limiter::LimiterIdentifier::Token(path) if path == "sub"));

        for body in [
            r#"policies { limiter extends "default" { strategy = "leaky" } }"#,
            r#"policies { limiter extends "default" { key_seed = "x" } }"#,
        ] {
            let (_, errors) = gateway_from(&format!(r#"path "/x" {{ backend = upstream("api") {body} }}"#));
            assert!(!fatal(&errors).is_empty(), "{body}");
        }
    }

    #[test]
    fn same_path_with_other_methods_is_allowed() {
        let (gateway, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = upstream("api")
                match "GET /users" { }
                match "POST|PUT /users" { backend = upstream("users") }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        assert_eq!(gateway.unwrap().routes.len(), 2);
    }

    #[test]
    fn same_path_with_a_common_method_is_rejected() {
        let (_, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = upstream("api")
                match "GET|POST /users" { }
                match "POST /users" { }
            }"#,
        );
        assert!(
            fatal(&errors).iter().any(|e| e.contains("declared twice with a common method")),
            "{:?}",
            fatal(&errors)
        );

        let (_, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = upstream("api")
                match "/users" { }
                match "DELETE /users" { }
            }"#,
        );
        assert!(
            fatal(&errors).iter().any(|e| e.contains("common method")),
            "a match without methods takes them all"
        );
    }

    #[test]
    fn routes_without_hosts_serve_the_local_names() {
        let (gateway, errors) = gateway_from(r#"route "/x" { backend = upstream("api") }"#);
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let context = crate::state::AppContext::build(&gateway.unwrap(), None).unwrap();

        for host in ["localhost:8080", "app.localhost", "127.0.0.1", "::1"] {
            assert!(
                context.router.match_route(Some(host), &http::Method::GET, "/x").is_ok(),
                "{host}"
            );
        }
        for host in ["api.example.com", "10.0.0.7"] {
            assert!(
                context.router.match_route(Some(host), &http::Method::GET, "/x").is_err(),
                "{host}"
            );
        }
    }

    #[test]
    fn any_host_is_explicit() {
        let (gateway, errors) = gateway_from(
            r#"route "/x" { hosts = ["*"] backend = upstream("api") }
            route "/x" { hosts = ["api.example.com"] backend = upstream("api") }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let context = crate::state::AppContext::build(&gateway.unwrap(), None).unwrap();

        for host in ["api.example.com", "10.0.0.7:8080", "svc.ns.svc.cluster.local", "localhost"] {
            assert!(
                context.router.match_route(Some(host), &http::Method::GET, "/x").is_ok(),
                "{host}"
            );
        }
    }

    #[test]
    fn local_routes_conflict_with_routes_for_local_names() {
        let (_, errors) = gateway_from(
            r#"route "/x" { backend = upstream("api") }
            route "/x" { hosts = ["localhost"] backend = upstream("api") }"#,
        );
        assert!(
            fatal(&errors).iter().any(|e| e.contains("on host 'localhost'")),
            "{:?}",
            fatal(&errors)
        );
    }

    #[test]
    fn hosts_are_validated() {
        for host in ["*", "api.example.com", "*.example.com", "example.com.", "10.0.0.7", "::1", "my_host"] {
            let (_, errors) = gateway_from(&format!(r#"route "/x" {{ hosts = ["{host}"] backend = upstream("api") }}"#));
            assert!(fatal(&errors).is_empty(), "{host}: {:?}", fatal(&errors));
        }

        for (host, message) in [
            ("localhost:8080", "without the port"),
            ("[::1]", "without brackets"),
            ("foo.*", "is not valid"),
            ("*foo.com", "is not valid"),
            ("*.", "is not valid"),
            ("a b.com", "is not valid"),
            ("-a.com", "is not valid"),
            ("**", "is not valid"),
        ] {
            let (_, errors) = gateway_from(&format!(r#"route "/x" {{ hosts = ["{host}"] backend = upstream("api") }}"#));
            assert!(
                fatal(&errors).iter().any(|e| e.contains(message)),
                "{host}: {:?}",
                fatal(&errors)
            );
        }

        let (_, errors) = gateway_from(r#"host ["api.example.com:443"] { backend = upstream("api") }"#);
        assert!(
            fatal(&errors).iter().any(|e| e.contains("without the port")),
            "{:?}",
            fatal(&errors)
        );
    }

    #[test]
    fn route_and_host_blocks_cannot_declare_the_same_path() {
        let (_, errors) = gateway_from(
            r#"route "/users" { hosts = ["example.com"] methods = ["GET"] backend = upstream("api") }
            host ["EXAMPLE.com"] { backend = upstream("api") match "POST /users" { } }"#,
        );
        assert!(
            fatal(&errors).iter().any(|e| e.contains("both a route block and a host block")),
            "{:?}",
            fatal(&errors)
        );

        let (_, errors) = gateway_from(
            r#"route "/users" { hosts = ["other.com"] backend = upstream("api") }
            host ["example.com"] { backend = upstream("api") match "/users" { } }"#,
        );
        assert!(fatal(&errors).is_empty(), "other hosts do not conflict: {:?}", fatal(&errors));
    }

    #[test]
    fn invalid_match_patterns_are_rejected() {
        for pattern in ["users", "get /users", "GET|/users", "GET users"] {
            let (_, errors) = gateway_from(&format!(
                r#"host ["example.com"] {{ backend = upstream("api") match "{pattern}" {{ }} }}"#
            ));
            assert!(
                fatal(&errors).iter().any(|e| e.contains("match")),
                "{pattern}: {:?}",
                fatal(&errors)
            );
        }
    }

    #[test]
    fn headers_are_merged_by_name() {
        let source = r#"routes { host ["example.com"] {
            headers { request_upstream { set = { X-A = "host", X-B = "host" } remove = ["X-C", "X-D"] } }
            match "/users" { headers { request_upstream { set = { x-b = "match", X-C = "match" } } } }
        } }"#;
        let raw = crate::config::dsl::parser::parse_raw_gateway(source).unwrap();
        let RawRoute::Host(host) = &raw.routes[0] else {
            panic!("expected a host block");
        };

        let routes = host.expand().unwrap();
        let headers = &routes[0].headers.as_ref().unwrap().request_upstream;
        assert_eq!(headers.set, vec![("X-A", "host"), ("x-b", "match"), ("X-C", "match")]);
        assert_eq!(headers.remove, vec!["X-D"], "a header the match sets is not removed");
    }

    #[test]
    fn nested_levels_keep_inherited_appends() {
        let source = r#"routes { host ["example.com"] {
            headers { response_egress { append = { Vary = "Origin", X-A = "host" } } }
            match "/users" { headers { response_egress { append = { Vary = "Accept" } set = { X-A = "match" } } } }
        } }"#;
        let raw = crate::config::dsl::parser::parse_raw_gateway(source).unwrap();
        let RawRoute::Host(host) = &raw.routes[0] else {
            panic!("expected a host block");
        };

        let routes = host.expand().unwrap();
        let headers = &routes[0].headers.as_ref().unwrap().response_egress;
        assert_eq!(headers.append, vec![("Vary", "Origin"), ("Vary", "Accept")]);
        assert_eq!(
            headers.set,
            vec![("X-A", "match")],
            "a header the match sets drops the inherited append"
        );
    }

    #[test]
    fn match_cannot_set_methods_or_hosts() {
        let source = r#"routes { host ["example.com"] { match "/users" { methods = ["GET"] } } }"#;
        assert!(crate::config::dsl::parser::parse_raw_gateway(source).is_err());

        let source = r#"routes { host ["example.com"] { hosts = ["other.com"] } }"#;
        assert!(crate::config::dsl::parser::parse_raw_gateway(source).is_err());
    }

    #[test]
    fn static_config_follows_the_inherited_backend() {
        let (gateway, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = static("/var/www")
                static_config { listing = true }

                match "/files/*" { }
                match "/api/*" { backend = upstream("api") }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let gateway = gateway.unwrap();

        assert_eq!(upstream_of(route(&gateway, "/files/*")), "static");
        assert_eq!(
            upstream_of(route(&gateway, "/api/*")),
            "api",
            "an own backend drops the host static_config"
        );
    }

    #[test]
    fn catch_all_match_keeps_serving_its_base_path() {
        let (gateway, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = upstream("api")
                policies { cors = "web" }
                match "GET /users/*" { }
                match "POST|PUT /users" { backend = upstream("users") }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));

        let context = crate::state::AppContext::build(&gateway.unwrap(), None).unwrap();
        let get = context.router.match_route(Some("example.com"), &http::Method::GET, "/users").unwrap();
        let post = context.router.match_route(Some("example.com"), &http::Method::POST, "/users").unwrap();

        assert!(matches!(&get.value.backend, BackendTarget::Upstream(u) if &*u.name == "api"));
        assert!(matches!(&post.value.backend, BackendTarget::Upstream(u) if &*u.name == "users"));
    }

    #[test]
    fn routes_of_one_path_are_chosen_by_method_at_runtime() {
        let (gateway, errors) = gateway_from(
            r#"host ["example.com"] {
                backend = upstream("api")
                policies { cors = "web" }
                match "GET /users" { }
                match "POST /users" { backend = upstream("users") }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));

        let context = crate::state::AppContext::build(&gateway.unwrap(), None).expect("both routes register");
        let router = &context.router;

        let get = router.match_route(Some("example.com"), &http::Method::GET, "/users").unwrap();
        let post = router.match_route(Some("example.com"), &http::Method::POST, "/users").unwrap();
        let preflight = router.match_route(Some("example.com"), &http::Method::OPTIONS, "/users");

        assert!(matches!(&get.value.backend, BackendTarget::Upstream(u) if &*u.name == "api"));
        assert!(matches!(&post.value.backend, BackendTarget::Upstream(u) if &*u.name == "users"));
        assert!(preflight.is_ok(), "one of the CORS routes answers preflights");
        assert!(router.match_route(Some("example.com"), &http::Method::DELETE, "/users").is_err());
    }

    #[test]
    fn listener_firewall_and_trusted_proxies() {
        let (listener, errors) = listener_from(
            r#"listener "public" {
                address = "0.0.0.0:8443"
                firewall { allow = [] deny = ["203.0.113.0/24"] }
                trusted_proxies {
                    allowed_ips = ["173.245.48.0/20"]
                    real_ip_header = "CF-Connecting-IP"
                    on_untrusted = "reject"
                }
            }"#,
        );

        assert!(errors.is_empty(), "{:?}", fatal(&errors));
        let listener = listener.unwrap();
        let firewall = listener.firewall.as_ref().unwrap();
        let trusted = listener.trusted_proxies.as_ref().unwrap();

        assert!(!firewall.admits("203.0.113.7".parse().unwrap()));
        assert!(trusted.is_trusted("173.245.48.9".parse().unwrap()));
        assert_eq!(trusted.on_untrusted(), OnUntrusted::Reject);
        assert_eq!(trusted.real_ip_header().unwrap(), "cf-connecting-ip");
    }

    #[test]
    fn trusted_proxies_require_header() {
        let (listener, errors) = listener_from(
            r#"listener "origin" {
                address = "0.0.0.0:8080"
                trusted_proxies {
                    allowed_ips = ["147.243.0.0/16"]
                    real_ip_header = "X-Forwarded-For"
                    on_untrusted = "reject"
                    require_header { name = "X-Azure-FDID" value = "my-profile-id" }
                }
            }"#,
        );

        assert!(errors.is_empty(), "{:?}", fatal(&errors));
        let trusted = listener.unwrap().trusted_proxies.clone().unwrap();
        assert_eq!(trusted.required_header().unwrap().name(), "x-azure-fdid");

        let mut headers = http::HeaderMap::new();
        let edge = Some("147.243.1.1".parse().unwrap());
        assert!(!trusted.trusts(edge, &headers));
        headers.insert("x-azure-fdid", HeaderValue::from_static("my-profile-id"));
        assert!(trusted.trusts(edge, &headers));
    }

    #[test]
    fn require_header_needs_name_value_and_allowed_ips() {
        let (_, errors) = listener_from(
            r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { require_header { name = "X-Origin-Secret" } } }"#,
        );
        let errors = fatal(&errors);
        assert!(
            errors.iter().any(|e| e.contains("require_header needs a value")),
            "{errors:?}"
        );
        assert!(
            errors.iter().any(|e| e.contains("require_header needs allowed_ips")),
            "{errors:?}"
        );

        let (_, errors) = listener_from(
            r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { allowed_ips = ["10.0.0.0/8"] require_header { name = "bad header" value = "x" } } }"#,
        );
        assert!(fatal(&errors).iter().any(|e| e.contains("invalid trusted_proxies.require_header name")));

        let (_, errors) = listener_from(
            r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { allowed_ips = ["10.0.0.0/8"] require_header { name = "X-Origin-Secret" value = "" } } }"#,
        );
        assert!(fatal(&errors).iter().any(|e| e.contains("require_header value: the inline value is empty")));
    }

    #[test]
    fn unix_socket_accepts_require_header() {
        let (listener, errors) = listener_from(
            r#"listener "l" {
                address = "unix:/run/ophan/edge.sock"
                permissions = "0660"
                trusted_proxies {
                    real_ip_header = "X-Forwarded-For"
                    require_header { name = "X-Origin-Secret" value = "s3cret" }
                }
            }"#,
        );

        assert!(errors.is_empty(), "{:?}", fatal(&errors));
        assert!(listener.unwrap().trusted_proxies.as_ref().unwrap().required_header().is_some());
    }

    #[test]
    fn header_without_allowed_ips_is_rejected() {
        let (_, errors) =
            listener_from(r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { real_ip_header = "X-Forwarded-For" } }"#);
        assert!(fatal(&errors).iter().any(|e| e.contains("needs allowed_ips")));
    }

    #[test]
    fn reject_without_allowed_ips_is_rejected() {
        let (_, errors) =
            listener_from(r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { on_untrusted = "reject" } }"#);
        assert!(fatal(&errors).iter().any(|e| e.contains("every connection is rejected")));
    }

    #[test]
    fn open_ranges_cannot_be_trusted() {
        let (_, errors) = listener_from(
            r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { allowed_ips = ["0.0.0.0/0"] real_ip_header = "X-Real-IP" } }"#,
        );
        assert!(fatal(&errors).iter().any(|e| e.contains("0.0.0.0/0")));
    }

    #[test]
    fn invalid_on_untrusted_is_rejected() {
        let (_, errors) = listener_from(
            r#"listener "l" { address = "0.0.0.0:8080" trusted_proxies { allowed_ips = ["10.0.0.0/8"] on_untrusted = "deny" } }"#,
        );
        assert!(fatal(&errors).iter().any(|e| e.contains("on_untrusted")));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_requires_real_ip_header() {
        let (_, errors) = listener_from(r#"listener "uds" { address = "unix:/run/ophan.sock" }"#);
        assert!(fatal(&errors).iter().any(|e| e.contains("real_ip_header` is required")));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_permissions_default_to_owner_only() {
        let (listener, errors) = listener_from(
            r#"listener "uds" { address = "unix:/run/ophan.sock" trusted_proxies { real_ip_header = "X-Forwarded-For" } }"#,
        );
        assert!(fatal(&errors).is_empty(), "{errors:?}");
        assert_eq!(listener.unwrap().permissions, Some(DEFAULT_UNIX_SOCKET_MODE));

        let (listener, _) = listener_from(
            r#"listener "uds" { address = "unix:/run/ophan.sock" permissions = "0660" trusted_proxies { real_ip_header = "X-Forwarded-For" } }"#,
        );
        assert_eq!(listener.unwrap().permissions, Some(0o660));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_rejects_firewall_and_allowed_ips() {
        let (_, errors) = listener_from(
            r#"listener "uds" {
                address = "unix:/run/ophan.sock"
                firewall { deny = ["203.0.113.0/24"] }
                trusted_proxies { allowed_ips = ["10.0.0.0/8"] real_ip_header = "CF-Connecting-IP" }
            }"#,
        );
        let errors = fatal(&errors);
        assert!(errors.iter().any(|e| e.contains("firewall does not apply")));
        assert!(errors.iter().any(|e| e.contains("only `real_ip_header` applies")));
    }

    #[cfg(unix)]
    #[test]
    fn unix_socket_with_header_and_permissions() {
        let (listener, errors) = listener_from(
            r#"listener "uds" {
                address = "unix:/run/ophan.sock"
                permissions = "0660"
                trusted_proxies { real_ip_header = "CF-Connecting-IP" }
            }"#,
        );
        assert!(errors.is_empty(), "{:?}", fatal(&errors));
        assert_eq!(listener.unwrap().permissions, Some(0o660));
    }

    #[test]
    fn permissions_only_apply_to_unix_sockets() {
        let (_, errors) = listener_from(r#"listener "l" { address = "0.0.0.0:8080" permissions = "0660" }"#);
        assert!(fatal(&errors).iter().any(|e| e.contains("only apply to unix sockets")));
    }

    #[test]
    fn route_protocols_are_compiled_without_the_ignored_warning() {
        let (gateway, errors) = gateway_from(r#"path "/feed" { protocols = ["http1", "http2"] backend = upstream("api") }"#);
        assert!(errors.is_empty(), "{errors:?}");
        let feed = route(gateway.as_ref().unwrap(), "/feed");
        assert!(feed.protocols.accepts(RequestProtocol::Http2));
        assert!(!feed.protocols.accepts(RequestProtocol::WebSocket));
    }

    #[test]
    fn route_websocket_warns_when_the_upstream_cannot_upgrade() {
        let (_, errors) = gateway_from(r#"path "/ws" { protocols = ["websocket"] backend = upstream("api") }"#);
        assert!(!errors.iter().any(|e| e.message.contains("upgrades will fail")), "{errors:?}");

        let source = r#"name = "gw"
            listeners { listener "http" { address = "127.0.0.1:8080" } }
            upstreams {
                upstream "h2" { static_servers = [{ endpoint = "127.0.0.1:3000", protocol = "http2" }] }
                upstream "grpc" { static_servers = [{ endpoint = "127.0.0.1:3001", protocol = "grpc" }] }
            }
            routes {
                path "/h2" { protocols = ["http1", "websocket"] backend = upstream("h2") }
                path "/grpc" { protocols = ["grpc", "websocket"] backend = upstream("grpc") }
            }"#;
        let raw = crate::config::dsl::parser::parse_raw_gateway(source).expect("valid syntax");
        let mut errors = Vec::new();
        compile_gateway(&raw, &mut errors);
        let warned = |path: &str| {
            errors
                .iter()
                .any(|e| e.warning && e.message.starts_with(&format!("route '{path}'")) && e.message.contains("websocket"))
        };
        assert!(!warned("/h2"), "{errors:?}");
        assert!(warned("/grpc"), "{errors:?}");
    }

    #[test]
    fn firewall_iface_accepts_a_string_or_an_array() {
        let (listener, _) =
            listener_from(r#"listener "l" { address = "0.0.0.0:443" firewall { allow = ["10.0.0.0/8"] iface = "eth0" } }"#);
        let xdp = listener.unwrap().xdp.clone().unwrap();
        assert_eq!(xdp.ifaces.len(), 1);
        assert_eq!(xdp.rules.port, 443);

        let (listener, _) = listener_from(
            r#"listener "l" { address = "0.0.0.0:443" firewall { deny = ["203.0.113.0/24"] iface = ["eth0", "eth1", "eth0"] } }"#,
        );
        let xdp = listener.unwrap().xdp.clone().unwrap();
        assert_eq!(xdp.ifaces.iter().map(|i| i.as_str()).collect::<Vec<_>>(), ["eth0", "eth1"]);
    }

    #[test]
    fn firewall_iface_rejects_invalid_names() {
        let (_, errors) = listener_from(
            r#"listener "l" { address = "0.0.0.0:443" firewall { allow = ["10.0.0.0/8"] iface = ["", "a/b", "averyveryverylongname"] } }"#,
        );
        assert_eq!(
            fatal(&errors).iter().filter(|e| e.contains("not a valid network interface name")).count(),
            3
        );
    }

    #[test]
    fn firewall_iface_without_rules_is_not_attached() {
        let (listener, errors) = listener_from(r#"listener "l" { address = "0.0.0.0:443" firewall { iface = "eth0" } }"#);
        assert!(listener.unwrap().xdp.is_none());
        assert!(errors.iter().any(|e| e.warning && e.message.contains("no allow or deny rules")));
    }

    #[cfg(all(target_os = "linux", not(feature = "xdp")))]
    #[test]
    fn firewall_iface_warns_without_xdp_support() {
        let (listener, errors) =
            listener_from(r#"listener "l" { address = "0.0.0.0:443" firewall { allow = ["10.0.0.0/8"] iface = "eth0" } }"#);
        assert!(listener.unwrap().xdp.is_some());
        assert!(
            errors.iter().any(|e| e.warning && e.message.contains("feature `xdp`")),
            "{errors:?}"
        );
    }

    #[test]
    fn xdp_listeners_sharing_a_port_need_the_same_firewall() {
        let (a, _) =
            listener_from(r#"listener "a" { address = "10.0.0.1:443" firewall { allow = ["10.0.0.0/8"] iface = "eth0" } }"#);
        let (b, _) = listener_from(r#"listener "b" { address = "10.0.0.2:443" }"#);
        let (c, _) =
            listener_from(r#"listener "c" { address = "10.0.0.3:443" firewall { allow = ["10.0.0.0/8"] iface = "eth0" } }"#);

        let mut errors = Vec::new();
        check_xdp_ports(&[a.clone().unwrap(), b.unwrap()], &mut errors);
        assert!(fatal(&errors).iter().any(|e| e.contains("share port 443")));

        let mut errors = Vec::new();
        check_xdp_ports(&[a.unwrap(), c.unwrap()], &mut errors);
        assert!(errors.is_empty(), "{errors:?}");
    }

    fn compile_gateways(gateways: &[&str]) -> CResult<OphanConfig> {
        let master = parse_raw_master(r#"master "m" { includes = "gateways/*.conf" }"#).unwrap();
        let gateways = gateways
            .iter()
            .map(|src| {
                let gateway = crate::config::dsl::parser::parse_raw_gateway(src).expect("valid syntax");
                (gateway.name, gateway)
            })
            .collect();
        compile(&RawConfig { master, gateways })
    }

    #[test]
    fn a_configuration_without_listeners_is_rejected() {
        let errors = compile_gateways(&[r#"name = "gw" routes { path "/*" { backend = static("/tmp") } }"#]).unwrap_err();
        assert!(errors.iter().any(|e| e.message.contains("no listener is configured")));

        let errors = compile_gateways(&[]).unwrap_err();
        assert!(errors.iter().any(|e| e.message.contains("no listener is configured")));
    }

    #[test]
    fn a_gateway_without_listeners_is_allowed_next_to_one_with_listeners() {
        let config = compile_gateways(&[
            r#"name = "a" listeners { listener "http" { address = "127.0.0.1:8080" } } routes { path "/*" { backend = static("/tmp") } }"#,
            r#"name = "b" routes { path "/*" { backend = static("/tmp") } }"#,
        ]);
        assert!(config.is_ok());
    }

    fn upstream_tls(servers: &str, tls: &str) -> (Option<GatewayConfig>, Vec<CompileError>) {
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
        let tls = tls.replace("$F", fixtures);
        let source = format!(
            r#"name = "gw"
            listeners {{ listener "http" {{ address = "127.0.0.1:8080" }} }}
            upstreams {{ upstream "secure" {{ static_servers = {servers} tls {{ {tls} }} }} }}
            routes {{ path "/*" {{ backend = upstream("secure") }} }}"#
        );
        let raw = crate::config::dsl::parser::parse_raw_gateway(&source).expect("valid syntax");
        let mut errors = Vec::new();
        let gateway = compile_gateway(&raw, &mut errors);
        (gateway, errors)
    }

    #[test]
    fn tls_versions_map_to_known_s2n_policies() {
        for version in [TlsVersion::Tls12, TlsVersion::Tls13] {
            let policy = pingora::tls::S2NPolicy::from_version(version.to_s2n_policy()).unwrap();
            assert!(
                pingora::tls::ConfigBuilder::new().set_security_policy(&policy).is_ok(),
                "{version:?} -> {}",
                version.to_s2n_policy()
            );
        }
    }

    #[test]
    fn upstream_tls_with_ca_and_client_certificate() {
        let (gateway, errors) = upstream_tls(
            r#"["10.0.0.5:8443"]"#,
            r#"sni = "api.internal" ca = "$F/cert.pem" cert = "$F/cert.pem" key = "$F/key.pem" versions = ["TLS1.3"]"#,
        );
        assert!(errors.is_empty(), "{errors:?}");

        let gateway = gateway.unwrap();
        let tls = gateway.upstreams[0].tls.as_ref().unwrap();
        assert_eq!(tls.sni.as_deref(), Some("api.internal"));
        assert!(tls.verify && tls.ca.is_some() && tls.client_cert_key.is_some());
        assert_eq!(tls.min_version, TlsVersion::Tls13);
        assert_eq!(tls.current_fingerprint(), Some(tls.fingerprint));
    }

    #[test]
    fn upstream_tls_rejects_a_client_key_that_does_not_match() {
        let (_, errors) = upstream_tls(
            r#"["https://api.internal"]"#,
            r#"cert = "$F/cert.pem" key = "$F/other-key.pem""#,
        );
        assert!(fatal(&errors).iter().any(|e| e.contains("cannot be loaded")), "{errors:?}");

        let (_, errors) = upstream_tls(r#"["https://api.internal"]"#, r#"cert = "$F/cert.pem""#);
        assert!(fatal(&errors).iter().any(|e| e.contains("go together")), "{errors:?}");
    }

    #[test]
    fn upstream_tls_needs_a_name_to_verify_ip_servers() {
        let (_, errors) = upstream_tls(r#"["10.0.0.5:8443"]"#, "");
        assert!(fatal(&errors).iter().any(|e| e.contains("set tls.sni")), "{errors:?}");

        let (gateway, errors) = upstream_tls(r#"["10.0.0.5:8443"]"#, "verify = false");
        assert!(fatal(&errors).is_empty());
        assert!(errors.iter().any(|e| e.warning && e.message.contains("not verified")));
        assert!(!gateway.unwrap().upstreams[0].tls.as_ref().unwrap().verify);

        let (_, errors) = upstream_tls(r#"["https://api.internal"]"#, "");
        assert!(errors.is_empty(), "{errors:?}");
    }

    fn tls_listener(cert: &str, key: &str) -> Vec<CompileError> {
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
        let (_, errors) = listener_from(&format!(
            r#"listener "https" {{
                address = "127.0.0.1:8443"
                tls {{ cert = "{fixtures}/{cert}" key = "{fixtures}/{key}" }}
            }}"#
        ));
        errors
    }

    #[test]
    fn tls_files_are_loaded_at_compile_time() {
        let errors = tls_listener("cert.pem", "key.pem");
        assert!(errors.is_empty(), "{:?}", fatal(&errors));
    }

    #[test]
    fn tls_fingerprint_follows_the_file_contents() {
        let fixtures = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/tls");
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = (dir.path().join("cert.pem"), dir.path().join("key.pem"));
        std::fs::copy(format!("{fixtures}/cert.pem"), &cert).unwrap();
        std::fs::copy(format!("{fixtures}/key.pem"), &key).unwrap();

        let (listener, errors) = listener_from(&format!(
            r#"listener "https" {{ address = "127.0.0.1:8443" tls {{ cert = "{}" key = "{}" }} }}"#,
            cert.display(),
            key.display()
        ));
        assert!(errors.is_empty(), "{:?}", fatal(&errors));

        let listener = listener.unwrap();
        let SecurityConfig::Tls { certs, .. } = &listener.security else {
            panic!("not a TLS listener")
        };
        assert_eq!(certs.current_fingerprint(), Some(certs.fingerprint));

        std::fs::copy(format!("{fixtures}/other-key.pem"), &key).unwrap();
        assert_ne!(certs.current_fingerprint(), Some(certs.fingerprint));

        std::fs::remove_file(&key).unwrap();
        assert_eq!(certs.current_fingerprint(), None);
    }

    #[test]
    fn tls_missing_file_reports_the_path() {
        let errors = tls_listener("cert.pem", "missing.pem");
        assert!(fatal(&errors).iter().any(|e| e.contains("ssl key") && e.contains("missing.pem")));
    }

    #[test]
    fn tls_key_that_does_not_match_the_cert_is_rejected() {
        let errors = tls_listener("cert.pem", "other-key.pem");
        assert!(
            fatal(&errors).iter().any(|e| e.contains("cannot be loaded")),
            "{:?}",
            fatal(&errors)
        );
    }

    #[test]
    fn tls_cert_that_is_not_a_certificate_is_rejected() {
        let errors = tls_listener("key.pem", "key.pem");
        assert!(
            fatal(&errors).iter().any(|e| e.contains("cannot be loaded")),
            "{:?}",
            fatal(&errors)
        );
    }

    #[test]
    fn legacy_network_policy_is_mapped_with_a_warning() {
        let (listener, errors) = listener_from(
            r#"listener "l" {
                address = "0.0.0.0:8080"
                network_policy {
                    allowed_ip_ranges = ["10.0.0.0/8"]
                    blocked_ip_ranges = ["10.0.0.66/32"]
                    proxy_allowed_ips = ["10.1.0.0/16"]
                    policy = "deny"
                }
            }"#,
        );

        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        assert!(errors.iter().any(|e| e.warning && e.message.contains("deprecated")));

        let listener = listener.unwrap();
        let firewall = listener.firewall.as_ref().unwrap();
        let trusted = listener.trusted_proxies.as_ref().unwrap();

        assert!(!firewall.admits("10.0.0.66".parse().unwrap()));
        assert!(firewall.admits("10.2.0.1".parse().unwrap()));
        assert_eq!(trusted.on_untrusted(), OnUntrusted::Reject);
        assert_eq!(trusted.real_ip_header().unwrap(), "x-forwarded-for");
    }

    #[test]
    fn legacy_and_new_blocks_cannot_be_mixed() {
        let (_, errors) = listener_from(
            r#"listener "l" {
                address = "0.0.0.0:8080"
                network_policy { allowed_ip_ranges = ["10.0.0.0/8"] }
                firewall { deny = ["203.0.113.0/24"] }
            }"#,
        );
        assert!(fatal(&errors).iter().any(|e| e.contains("cannot be combined")));
    }

    fn master_from(body: &str) -> (MasterConfig, Vec<CompileError>) {
        let source = format!("master \"m\" {{ {body} }}");
        let raw = parse_raw_master(&source).expect("valid syntax");
        let mut errors = Vec::new();
        let master = compile_master(&raw, &mut errors);
        (master, errors)
    }

    #[test]
    fn max_open_files() {
        let (master, errors) = master_from("");
        assert!(
            errors.is_empty() && master.max_open_files.is_none(),
            "raised to the hard limit by default"
        );

        let (master, errors) = master_from("max_open_files = 65536");
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(master.max_open_files, Some(65536));

        let (master, errors) = master_from("max_open_files = 10");
        assert!(errors.iter().any(|e| e.to_string().contains("at least 64")), "{errors:?}");
        assert!(master.max_open_files.is_none());
    }

    fn write_temp_master(content: &str) -> tempfile::NamedTempFile {
        use std::io::Write;

        let mut file = tempfile::NamedTempFile::new().unwrap();
        file.write_all(content.as_bytes()).unwrap();
        file
    }

    #[test]
    fn config_pid_is_read_from_the_master_file() {
        let file = write_temp_master(
            r#"master "ophan-01" {
    workers = "auto"
    pid = "/srv/ophan/run/ophan.pid"
    logging { output = "/var/log/ophan/error.log" }
    includes = "/etc/ophan/gateways/*.conf"
}
"#,
        );
        assert_eq!(get_config_pid(file.path()), Some(PathBuf::from("/srv/ophan/run/ophan.pid")));
    }

    #[test]
    fn config_pid_is_none_when_missing_or_blank() {
        let file = write_temp_master(r#"master "m" { includes = "gateways/*.conf" }"#);
        assert_eq!(get_config_pid(file.path()), None);

        let file = write_temp_master(r#"master "m" { pid = "  " }"#);
        assert_eq!(get_config_pid(file.path()), None);

        assert_eq!(get_config_pid(Path::new("/nonexistent/master.conf")), None);
    }

    #[test]
    fn master_defaults_suit_containers() {
        let (master, errors) = master_from("");
        assert!(fatal(&errors).is_empty());
        assert_eq!(master.user, None);
        assert_eq!(master.pid, None);
        assert_eq!(master.log, LogConfig::default());
        assert_eq!(master.log.output, LogOutput::Stderr);
        assert_eq!(master.admin, None);
        assert_eq!(master.shutdown, ShutdownConfig::default());
        assert_eq!(master.reload.watch, None);
        assert!(!master.tracing.propagation.is_enabled());
    }

    #[test]
    fn master_log_block() {
        let (master, errors) =
            master_from(r#"logging { format = "json"  level = "debug"  output = "/var/log/ophan/error.log"  access_log { } }"#);
        assert!(fatal(&errors).is_empty());
        assert_eq!(master.log.format, LogFormat::Json);
        assert_eq!(master.log.level, LogLevel::Debug);
        assert_eq!(master.log.output, LogOutput::File("/var/log/ophan/error.log".into()));
        assert_eq!(master.log.access_log, Some(LogOutput::Stdout));

        let (master, _) = master_from(r#"logging { access_log { enabled = false  output = "stderr" } }"#);
        assert_eq!(master.log.access_log, None);
    }

    #[test]
    fn master_log_rejects_unknown_values() {
        let (_, errors) = master_from(r#"logging { format = "xml"  level = "loud"  output = "" }"#);
        let fatal = fatal(&errors);
        assert_eq!(fatal.len(), 3, "{fatal:?}");
    }

    #[test]
    fn admin_defaults_paths_and_accepts_tcp() {
        let (master, errors) = master_from(r#"admin { listen = "0.0.0.0:9090" }"#);
        assert!(fatal(&errors).is_empty());

        let admin = master.admin.unwrap();
        assert_eq!(admin.listen, ListenerAddress::Tcp("0.0.0.0:9090".parse().unwrap()));
        assert_eq!(admin.metrics.as_deref(), Some("/metrics"));
        assert_eq!(admin.health.as_deref(), Some("/"));
    }

    #[cfg(unix)]
    #[test]
    fn admin_accepts_unix_socket_and_custom_paths() {
        let (master, errors) =
            master_from(r#"admin { listen = "unix:/run/ophan/admin.sock"  metrics = "/m"  health = "/probes/" }"#);
        assert!(fatal(&errors).is_empty());

        let admin = master.admin.unwrap();
        assert_eq!(admin.listen, ListenerAddress::Uds("/run/ophan/admin.sock".into()));
        assert_eq!(admin.metrics.as_deref(), Some("/m"));
        assert_eq!(admin.health.as_deref(), Some("/probes"));
    }

    #[test]
    fn admin_rejects_missing_listen_bad_paths_and_overlaps() {
        for body in [
            r#"admin { }"#,
            r#"admin { listen = "example.com:9090" }"#,
            r#"admin { listen = "127.0.0.1:9090"  metrics = "metrics" }"#,
            r#"admin { listen = "127.0.0.1:9090"  health = "/he alth" }"#,
            r#"admin { listen = "127.0.0.1:9090"  metrics = "/readyz" }"#,
            r#"admin { listen = "127.0.0.1:9090"  metrics = "/probes/livez"  health = "/probes" }"#,
        ] {
            let (_, errors) = master_from(body);
            assert!(!fatal(&errors).is_empty(), "{body}");
        }

        let (master, errors) = master_from(r#"admin { listen = "127.0.0.1:9090"  metrics = false  health = false }"#);
        assert!(fatal(&errors).is_empty());
        assert!(errors.iter().any(|e| e.warning && e.message.contains("serves nothing")));
        assert_eq!(master.admin.unwrap().metrics, None);
    }

    #[test]
    fn shutdown_and_reload() {
        let (master, _) = master_from(r#"shutdown { drain_delay = "5s" }  reload { watch = "10s" }"#);
        assert_eq!(master.shutdown.drain_delay, Duration::from_secs(5));
        assert_eq!(master.shutdown.timeout, ShutdownConfig::default().timeout);
        assert_eq!(master.reload.watch, Some(Duration::from_secs(10)));
    }

    #[test]
    fn tracing_propagation_and_otlp() {
        let (master, errors) = master_from("tracing { }");
        assert!(fatal(&errors).is_empty());
        assert_eq!(master.tracing.propagation, TracePropagation { w3c: true, b3: false });
        assert_eq!(master.tracing.otlp, None);

        let (master, errors) =
            master_from(r#"tracing { propagate = ["w3c", "b3"]  otlp { endpoint = "http://otel:4318"  sample = 0.1 } }"#);
        assert!(fatal(&errors).is_empty());
        assert_eq!(master.tracing.propagation, TracePropagation { w3c: true, b3: true });
        assert_eq!(
            master.tracing.otlp,
            Some(OtlpConfig { endpoint: "http://otel:4318".into(), sample: 0.1 })
        );
    }

    #[test]
    fn tracing_rejects_bad_settings() {
        for body in [
            r#"tracing { propagate = ["jaeger"] }"#,
            r#"tracing { otlp { } }"#,
            r#"tracing { otlp { endpoint = "otel:4318" } }"#,
            r#"tracing { otlp { endpoint = "http://otel:4318"  sample = 2 } }"#,
            r#"tracing { propagate = ["b3"]  otlp { endpoint = "http://otel:4318" } }"#,
        ] {
            let (_, errors) = master_from(body);
            assert!(!fatal(&errors).is_empty(), "{body}");
        }
    }

    #[cfg(not(feature = "upgrade"))]
    #[test]
    fn pid_is_ignored_without_upgrade() {
        let (master, errors) = master_from(r#"pid = "/run/ophan.pid""#);
        assert!(fatal(&errors).is_empty());
        assert!(errors.iter().any(|e| e.warning && e.message.contains("'pid' is ignored")));
        assert_eq!(master.pid.as_deref(), Some("/run/ophan.pid"));
    }

    fn upstream_from(body: &str) -> (Option<Arc<UpstreamConfig>>, Vec<CompileError>) {
        let source = format!("upstreams {{ upstream \"api\" {{ {body} }} }}");
        let raw = crate::config::dsl::parser::parse_raw_gateway(&source).expect("valid syntax");
        let mut errors = Vec::new();
        let upstream = compile_upstream(0, &raw.upstreams[0], &mut errors);
        (upstream, errors)
    }

    #[test]
    fn circuit_breaker() {
        let (upstream, errors) = upstream_from(
            r#"static_servers = ["127.0.0.1:8080"]
               circuit_breaker {
                   consecutive_failures = 3
                   failure_statuses     = [500, 503]
                   ejection_time        = "10s"
                   max_ejection_percent = 30
                   max_requests         = 100
               }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let breaker = upstream.unwrap().circuit_breaker.clone().unwrap();
        assert_eq!(breaker.consecutive_failures, 3);
        assert_eq!(&*breaker.failure_statuses, [500, 503]);
        assert_eq!(breaker.ejection_time, Duration::from_secs(10));
        assert_eq!(breaker.max_ejection_time, Duration::from_secs(300));
        assert_eq!(breaker.max_ejection_percent, 30);
        assert_eq!(breaker.max_requests, Some(100));

        let (upstream, _) = upstream_from(r#"static_servers = ["127.0.0.1:8080"]  circuit_breaker { }"#);
        assert_eq!(upstream.unwrap().circuit_breaker, Some(CircuitBreakerConfig::default()));

        let (upstream, _) = upstream_from(r#"static_servers = ["127.0.0.1:8080"]  circuit_breaker { ejection_time = "10m" }"#);
        assert_eq!(
            upstream.unwrap().circuit_breaker.as_ref().unwrap().max_ejection_time,
            Duration::from_secs(600)
        );

        for body in [
            "consecutive_failures = 0",
            "failure_statuses = [200]",
            r#"ejection_time = "0s""#,
            r#"ejection_time = "1m"  max_ejection_time = "30s""#,
            "max_ejection_percent = 101",
            "max_requests = 0",
        ] {
            let (_, errors) = upstream_from(&format!(
                r#"static_servers = ["127.0.0.1:8080"]  circuit_breaker {{ {body} }}"#
            ));
            assert!(
                fatal(&errors).iter().any(|e| e.contains("circuit_breaker")),
                "{body}: {errors:?}"
            );
        }
    }

    #[test]
    fn dns_discovery() {
        let (upstream, errors) = upstream_from(r#"discovery { driver = "dns"  dns = "API.default.svc.cluster.local:8080" }"#);
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));

        let discovery = upstream.unwrap().discovery.clone().unwrap();
        assert_eq!(
            discovery.driver,
            DiscoveryDriver::Dns {
                host: "api.default.svc.cluster.local".into(),
                port: 8080,
                nameserver: None
            }
        );
        assert_eq!(discovery.refresh_interval, DiscoveryConfig::DEFAULT_REFRESH_INTERVAL);
    }

    #[test]
    fn discovery_rejects_bad_settings() {
        for body in [
            r#"discovery { dns = "api:8080" }"#,
            r#"discovery { driver = "dns" }"#,
            r#"discovery { driver = "dns"  dns = "api" }"#,
            r#"discovery { driver = "dns"  dns = "api:0" }"#,
            r#"discovery { driver = "dns"  dns = "bad name:80" }"#,
            r#"discovery { driver = "dns"  dns = "api:8080"  refresh_interval = "500ms" }"#,
            r#"discovery { driver = "kubernetes" }"#,
            r#"discovery { driver = "zookeeper" }"#,
            r#"static_servers = ["127.0.0.1:80"]  discovery { driver = "dns"  dns = "api:8080" }"#,
            "",
        ] {
            let (_, errors) = upstream_from(body);
            assert!(!fatal(&errors).is_empty(), "{body}");
        }
    }

    #[test]
    fn weighted_servers() {
        let (upstream, errors) = upstream_from(
            r#"load_balance = "weighted_round_robin"
               static_servers = ["127.0.0.1:8080", { endpoint = "127.0.0.1:8081", weight = 3 }]"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let upstream = upstream.unwrap();
        assert_eq!(
            upstream.balance_strategy,
            crate::balancer::BalanceStrategy::WeightedRoundRobin
        );
        assert_eq!(upstream.servers.iter().map(|s| s.weight).collect::<Vec<_>>(), [1, 3]);

        let (_, errors) = upstream_from(r#"static_servers = [{ endpoint = "127.0.0.1:8081", weight = 0 }]"#);
        assert!(fatal(&errors).iter().any(|e| e.contains("weight must be at least 1")));
    }

    #[test]
    fn rewrites_are_checked() {
        let (gateway, errors) = gateway_from(
            r#"path "/v1/*" { backend = upstream("api") rewrite { replace { "/v1/*" = "/v2/$1" }  trailing_slash "strip" } }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let rewrite = route(gateway.as_ref().unwrap(), "/v1/*").rewrite.as_ref().unwrap();
        let uri: http::Uri = "/v1/users/".parse().unwrap();
        let rewritten = rewrite.rewrite_uri(&uri, uri.path(), &Default::default()).unwrap().unwrap();
        assert_eq!(rewritten.path(), "/v2/users", "trailing_slash \"strip\" applies");

        for body in [
            r#"rewrite { trailing_slash "sometimes" }"#,
            r#"rewrite { replace { "/a" = "/b/$1" } }"#,
            r#"rewrite { replace { "^/(a" = "/b" } }"#,
            r#"rewrite { replace { "/a" = "/b c" } }"#,
            r#"rewrite { replace { "/a/*" = "/b/$1#x" } }"#,
        ] {
            let (_, errors) = gateway_from(&format!(r#"path "/x" {{ backend = upstream("api") {body} }}"#));
            assert!(
                fatal(&errors).iter().any(|e| e.starts_with("route '/x'")),
                "{body}: {errors:?}"
            );
        }
    }

    #[test]
    fn header_rules_follow_the_http_specs() {
        let rejected = [
            (
                r#"request_upstream { set = { "Content-Length" = "10" } }"#,
                "frames the message",
            ),
            (r#"response_egress { remove = ["Transfer-Encoding"] }"#, "frames the message"),
            (r#"request_upstream { append = { "Connection" = "close" } }"#, "hop-by-hop"),
            (r#"response_egress { set = { "Upgrade" = "h2c" } }"#, "hop-by-hop"),
            (r#"request_upstream { set = { "TE" = "trailers" } }"#, "hop-by-hop"),
            (r#"request_upstream { append = { "Host" = "b.example" } }"#, "single value"),
            (
                r#"request_ingress { set = { "Host" = "b.example" } }"#,
                "set it in request_upstream",
            ),
            (r#"request_upstream { remove = ["Host"] }"#, "needs its 'host'"),
            (
                r#"response_egress { set = { "Host" = "b.example" } }"#,
                "'host' is a request header",
            ),
            (r#"response_origin { remove = ["Cookie"] }"#, "'cookie' is a request header"),
            (
                r#"request_upstream { append = { "Set-Cookie" = "a=1" } }"#,
                "'set-cookie' is a response header",
            ),
            (
                r#"response_egress { set = { "Set-Cookie" = "a=1" } }"#,
                "would drop every cookie",
            ),
            (
                r#"response_egress { append = { "Content-Type" = "text/plain" } }"#,
                "single value",
            ),
            (
                r#"request_upstream { append = { "Authorization" = "Bearer x" } }"#,
                "single value",
            ),
            (r#"request_upstream { append = { "Cookie" = "a=1" } }"#, "single value"),
            (r#"response_egress { append = { "Location" = "/x" } }"#, "single value"),
            (r#"response_egress { set = { "bad name" = "x" } }"#, "invalid header name"),
        ];
        for (stage, expected) in rejected {
            let (_, errors) = gateway_from(&format!(r#"path "/x" {{ backend = upstream("api") headers {{ {stage} }} }}"#));
            assert!(
                fatal(&errors).iter().any(|e| e.starts_with("route '/x': headers.") && e.contains(expected)),
                "{stage}: {errors:?}"
            );
        }

        let (_, errors) = gateway_from(
            r#"path "/x" {
                backend = upstream("api")
                headers {
                    request_ingress  { remove = ["Connection", "X-User-Id"] set = { "X-Edge" = "1" } }
                    request_upstream { set = { "Host" = "api.internal", "Authorization" = "Bearer x" } append = { "Via" = "1.1 ophan", "X-Forwarded-For" = "10.0.0.1" } }
                    response_origin  { remove = ["Server", "Set-Cookie"] set = { "X-Served-By" = "api" } }
                    response_egress  { set = { "Cache-Control" = "no-store", "Vary" = "Origin" } append = { "Set-Cookie" = "a=1", "Vary" = "Accept" } }
                }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
    }

    #[test]
    fn route_params_in_rewrites_and_headers() {
        let (gateway, errors) = gateway_from(
            r#"path "/users/:id/*" {
                backend = upstream("api")
                rewrite { path = "/v2/accounts/{id}/{*}" }
                headers { request_upstream { set = { "X-User-Id" = "{id}", "X-Note" = "{not a param}" } } }
            }"#,
        );
        assert!(fatal(&errors).is_empty(), "{:?}", fatal(&errors));
        let route = route(gateway.as_ref().unwrap(), "/users/:id/*");
        assert!(matches!(&route.rewrite, Some(UriRewrite::Path { template, .. }) if template.has_params()));

        let headers = route.headers.as_ref().unwrap();
        assert_eq!(headers.request_upstream_templates.set.len(), 1);
        assert_eq!(headers.request_upstream_templates.set[0].0, "x-user-id");
        assert!(headers.request_upstream.set.iter().any(|(name, _)| name == "x-note"));

        for body in [
            r#"rewrite { path = "/v2/{user}" }"#,
            r#"rewrite { path = "v2/{id}" }"#,
            r#"rewrite { path = "/v2/{id}"  strip_prefix = "/users" }"#,
            r#"rewrite { path = "/v2/a b/{id}" }"#,
            r#"rewrite { path = "/v2/{id}#top" }"#,
            r#"headers { request_upstream { set = { "X-User" = "{user}" } } }"#,
        ] {
            let (_, errors) = gateway_from(&format!(r#"path "/users/:id" {{ backend = upstream("api") {body} }}"#));
            assert!(
                fatal(&errors).iter().any(|e| e.starts_with("route '/users/:id'")),
                "{body}: {errors:?}"
            );
        }
    }

    fn raw_auth<'a>() -> RawAuthConfig<'a> {
        RawAuthConfig {
            issuer: Some("https://auth.example.com"),
            audiences: vec!["api"],
            ..Default::default()
        }
    }

    fn raw_refresh<'a>(enabled: Option<bool>, endpoint: Option<&'a str>) -> RawRefreshConfig<'a> {
        RawRefreshConfig {
            enabled,
            endpoint,
            dpop_header: None,
            sources: None,
            inject: None,
        }
    }

    #[test]
    fn auth_rejects_an_unknown_dpop_proof() {
        let raw = RawAuthConfig { dpop_proof: Some("requierd"), ..raw_auth() };

        assert!(build_auth_from_raw(&raw).unwrap_err().contains("invalid dpop_proof \"requierd\""));
    }

    #[test]
    fn auth_override_sets_the_dpop_proof() {
        let mut cfg = build_auth_from_raw(&raw_auth()).unwrap();
        assert_eq!(cfg.client.dpop_policy, DpopPolicy::Auto);

        merge_auth_override(
            &mut cfg,
            &RawAuthConfig { dpop_proof: Some("required"), ..Default::default() },
        )
        .unwrap();
        assert_eq!(cfg.client.dpop_policy, DpopPolicy::Required);

        let bad = RawAuthConfig { dpop_proof: Some("strictly"), ..Default::default() };
        assert!(merge_auth_override(&mut cfg, &bad).unwrap_err().contains("invalid dpop_proof"));
    }

    #[test]
    fn auth_accepts_several_audiences() {
        let raw = RawAuthConfig { audiences: vec!["api", "admin"], ..raw_auth() };

        let cfg = build_auth_from_raw(&raw).unwrap();
        let validator = &cfg.client.validator;
        assert_eq!(validator.audiences().len(), 2);
        assert!(validator.is_valid_audience("api"));
        assert!(validator.is_valid_audience("admin"));
        assert!(!validator.is_valid_audience("other"));
    }

    #[test]
    fn auth_requires_audiences() {
        let raw = RawAuthConfig { audiences: Vec::new(), ..raw_auth() };

        assert!(build_auth_from_raw(&raw).unwrap_err().contains("audiences is required"));
    }

    #[test]
    fn auth_override_replaces_the_audiences() {
        let mut cfg = build_auth_from_raw(&RawAuthConfig { audiences: vec!["api", "admin"], ..raw_auth() }).unwrap();
        let overrides = RawAuthConfig { audiences: vec!["billing"], ..Default::default() };

        merge_auth_override(&mut cfg, &overrides).unwrap();
        assert!(cfg.client.validator.is_valid_audience("billing"));
        assert!(!cfg.client.validator.is_valid_audience("api"));
    }

    #[test]
    fn auth_legacy_audience_warns() {
        let legacy = r#"path "/a" { backend = upstream("api") policies { auth { issuer = "https://i" audience = "api" } } }"#;
        let (_, errors) = gateway_from(legacy);
        assert!(
            errors.iter().any(|e| e.warning && e.message.contains("'audience' is deprecated")),
            "{errors:?}"
        );

        let current = r#"path "/a" { backend = upstream("api") policies { auth { issuer = "https://i" audiences = ["api"] } } }"#;
        let (_, errors) = gateway_from(current);
        assert!(!errors.iter().any(|e| e.message.contains("deprecated")), "{errors:?}");
    }

    #[test]
    fn auth_refresh_configures_oauth_client() {
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            client_secret: Some(RawSecretValue::literal("s3cret")),
            refresh: Some(raw_refresh(Some(true), Some("https://auth.example.com/oauth/token"))),
            ..raw_auth()
        };

        let cfg = build_auth_from_raw(&raw).unwrap();
        let client = cfg.client.oauth_client.expect("oauth client must be configured");

        assert_eq!(client.client_id, "edge");
        assert_eq!(client.client_secret.as_deref(), Some("s3cret"));
        assert_eq!(client.token_endpoint.as_deref(), Some("https://auth.example.com/oauth/token"));
        assert!(client.refresh_flow_enabled);
    }

    #[test]
    fn auth_refresh_block_defaults_to_enabled() {
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            refresh: Some(raw_refresh(None, None)),
            ..raw_auth()
        };

        let cfg = build_auth_from_raw(&raw).unwrap();
        assert!(cfg.client.oauth_client.unwrap().refresh_flow_enabled);
    }

    #[test]
    fn auth_refresh_disabled_keeps_client_without_refresh() {
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            refresh: Some(raw_refresh(Some(false), None)),
            ..raw_auth()
        };

        let cfg = build_auth_from_raw(&raw).unwrap();
        assert!(!cfg.client.oauth_client.unwrap().refresh_flow_enabled);
    }

    #[test]
    fn auth_refresh_without_endpoint_uses_the_issuer_discovery_outside_oidc() {
        let jwks = RawAuthMode::Jwks { uri: None, ttl: None, algorithms: vec!["RS256"] };
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            mode: Some(jwks),
            refresh: Some(raw_refresh(None, None)),
            ..raw_auth()
        };
        let client = build_auth_from_raw(&raw).unwrap().client.oauth_client.unwrap();
        assert_eq!(client.token_endpoint, None);
        assert_eq!(
            client.discovery_url.as_deref(),
            Some("https://auth.example.com/.well-known/openid-configuration")
        );

        let raw = RawAuthConfig {
            client_id: Some("edge"),
            refresh: Some(raw_refresh(None, None)),
            ..raw_auth()
        };
        let client = build_auth_from_raw(&raw).unwrap().client.oauth_client.unwrap();
        assert_eq!(client.discovery_url, None);
    }

    #[test]
    fn auth_jwks_rejects_unknown_algorithms() {
        let raw = RawAuthConfig {
            mode: Some(RawAuthMode::Jwks { uri: None, ttl: None, algorithms: vec!["RS256", "RS265"] }),
            ..raw_auth()
        };
        let err = build_auth_from_raw(&raw).unwrap_err();
        assert!(err.contains("RS265"), "{err}");
    }

    #[test]
    fn auth_refresh_names_the_dpop_refresh_header() {
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            refresh: Some(raw_refresh(None, None)),
            ..raw_auth()
        };
        assert_eq!(build_auth_from_raw(&raw).unwrap().dpop_refresh_header, "dpop-refresh");

        let custom = RawRefreshConfig {
            dpop_header: Some("X-Refresh-Proof"),
            ..raw_refresh(None, None)
        };
        let raw = RawAuthConfig { client_id: Some("edge"), refresh: Some(custom), ..raw_auth() };
        assert_eq!(build_auth_from_raw(&raw).unwrap().dpop_refresh_header, "x-refresh-proof");

        let invalid = RawRefreshConfig { dpop_header: Some("bad header"), ..raw_refresh(None, None) };
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            refresh: Some(invalid),
            ..raw_auth()
        };
        assert!(build_auth_from_raw(&raw).unwrap_err().contains("dpop_header"));
    }

    #[test]
    fn auth_refresh_without_client_id_is_rejected() {
        let raw = RawAuthConfig { refresh: Some(raw_refresh(Some(true), None)), ..raw_auth() };

        let err = build_auth_from_raw(&raw).unwrap_err();
        assert!(err.contains("client_id"), "{err}");
    }

    #[test]
    fn inject_targets_keep_cookie_attributes() {
        use crate::middlewares::auth::TokenDestination;
        use ophan_net::http::cookies::SameSite;

        let cookie = |same_site, secure| {
            RawInjectTarget::Cookie(RawCookieConfig {
                name: "op_token",
                prefix: None,
                path: Some("/app"),
                domain: None,
                http_only: Some(false),
                secure,
                same_site,
            })
        };

        match compile_inject_target(&cookie(Some("lax"), None)).unwrap() {
            TokenDestination::Cookie { name, path, domain, secure, http_only, same_site, .. } => {
                assert_eq!((name.as_str(), path.as_str()), ("op_token", "/app"));
                assert_eq!(domain, None);
                assert!(secure);
                assert!(!http_only);
                assert_eq!(same_site, SameSite::Lax);
            },
            other => panic!("expected a cookie, got {other:?}"),
        }
        assert!(matches!(
            compile_inject_target(&cookie(None, None)).unwrap(),
            TokenDestination::Cookie { same_site: SameSite::Strict, .. }
        ));

        let err = compile_inject_target(&cookie(Some("None"), Some(false))).unwrap_err();
        assert!(err.contains("secure"), "{err}");
        let err = compile_inject_target(&cookie(Some("sometimes"), None)).unwrap_err();
        assert!(err.contains("same_site"), "{err}");
        let err = compile_inject_target(&RawInjectTarget::Header { name: "bad header", prefix: None }).unwrap_err();
        assert!(err.contains("bad header"), "{err}");
        let err = compile_inject_target(&RawInjectTarget::Cookie(RawCookieConfig {
            name: "",
            prefix: None,
            path: None,
            domain: None,
            http_only: None,
            secure: None,
            same_site: None,
        }))
        .unwrap_err();
        assert!(err.contains("name"), "{err}");
    }

    fn cookie_target<'a>(name: &'a str, path: Option<&'a str>, domain: Option<&'a str>) -> RawInjectTarget<'a> {
        RawInjectTarget::Cookie(RawCookieConfig {
            name,
            prefix: None,
            path,
            domain,
            http_only: None,
            secure: None,
            same_site: None,
        })
    }

    #[test]
    fn inject_cookie_domain_is_a_host_name() {
        use crate::middlewares::auth::TokenDestination;

        for (written, kept) in [("example.com", "example.com"), (".Example.COM", "example.com")] {
            match compile_inject_target(&cookie_target("op", None, Some(written))).unwrap() {
                TokenDestination::Cookie { domain, .. } => assert_eq!(domain.as_deref(), Some(kept)),
                other => panic!("expected a cookie, got {other:?}"),
            }
        }

        for invalid in ["", ".", "exa mple.com", "example.com/path", "-example.com", "example.com:443"] {
            let err = compile_inject_target(&cookie_target("op", None, Some(invalid))).unwrap_err();
            assert!(err.contains("invalid domain"), "{invalid}: {err}");
        }
    }

    #[test]
    fn inject_cookie_name_prefixes_are_enforced() {
        assert!(compile_inject_target(&cookie_target("__Host-op", None, None)).is_ok());

        let err = compile_inject_target(&cookie_target("__Host-op", None, Some("example.com"))).unwrap_err();
        assert!(err.contains("__Host-"), "{err}");
        let err = compile_inject_target(&cookie_target("__Host-op", Some("/api"), None)).unwrap_err();
        assert!(err.contains("__Host-"), "{err}");

        let insecure = RawInjectTarget::Cookie(RawCookieConfig {
            name: "__Secure-op",
            prefix: None,
            path: None,
            domain: None,
            http_only: None,
            secure: Some(false),
            same_site: None,
        });
        assert!(compile_inject_target(&insecure).unwrap_err().contains("__Secure-"));
    }

    #[test]
    fn inject_prefixes_must_fit_where_they_are_written() {
        use crate::middlewares::auth::TokenDestination;

        let header = |prefix| RawInjectTarget::Header { name: "X-Api-Token", prefix: Some(prefix) };
        assert!(matches!(
            compile_inject_target(&header(" Token ")).unwrap(),
            TokenDestination::Header { prefix: Some(p), .. } if p == "Token"
        ));
        assert!(compile_inject_target(&header("To ken")).unwrap_err().contains("authentication scheme"));

        let cookie = |prefix| {
            RawInjectTarget::Cookie(RawCookieConfig {
                name: "op",
                prefix: Some(prefix),
                path: None,
                domain: None,
                http_only: None,
                secure: None,
                same_site: None,
            })
        };
        assert!(matches!(
            compile_inject_target(&cookie("tk_")).unwrap(),
            TokenDestination::Cookie { prefix: Some(p), .. } if p == "tk_"
        ));
        for invalid in ["Bearer ", "a;b", "q\"", "a,b"] {
            assert!(
                compile_inject_target(&cookie(invalid)).unwrap_err().contains("cannot carry"),
                "{invalid}"
            );
        }
    }

    fn refreshing<'a>(refresh: RawRefreshConfig<'a>) -> RawAuthConfig<'a> {
        RawAuthConfig {
            client_id: Some("edge"),
            refresh: Some(refresh),
            ..raw_auth()
        }
    }

    #[test]
    fn refresh_without_inject_mirrors_the_sources() {
        use crate::middlewares::auth::Inject;

        let cfg = build_auth_from_raw(&refreshing(raw_refresh(None, None))).unwrap();
        assert_eq!(cfg.inject_access_token_into, Inject::Mirror);
        assert_eq!(cfg.inject_refresh_token_into, Inject::Mirror);
        assert!(matches!(&cfg.refresh_sources, Some(TokenSource::Cookie { name, prefix: None }) if name == "refresh_token"));

        let only_refresh = RawRefreshConfig {
            inject: Some(RawInjectConfig {
                access_token: vec![],
                refresh_token: vec![cookie_target("op_refresh", None, None)],
            }),
            ..raw_refresh(None, None)
        };
        let cfg = build_auth_from_raw(&refreshing(only_refresh)).unwrap();
        assert_eq!(cfg.inject_access_token_into, Inject::Mirror);
        assert!(matches!(cfg.inject_refresh_token_into, Inject::To(_)));
    }

    #[test]
    fn refresh_needs_inject_for_sources_without_a_counterpart() {
        let query = |name| RawTokenSource::QueryParam { name, prefix: None };

        let raw = RawAuthConfig {
            sources: Some(vec![query("access_token")]),
            ..refreshing(raw_refresh(None, None))
        };
        let err = build_auth_from_raw(&raw).unwrap_err();
        assert!(
            err.contains("query parameter 'access_token'") && err.contains("inject.access_token"),
            "{err}"
        );

        let raw = refreshing(RawRefreshConfig { sources: Some(query("refresh")), ..raw_refresh(None, None) });
        let err = build_auth_from_raw(&raw).unwrap_err();
        assert!(err.contains("inject.refresh_token"), "{err}");

        let raw = RawAuthConfig {
            sources: Some(vec![query("access_token")]),
            ..refreshing(RawRefreshConfig {
                inject: Some(RawInjectConfig {
                    access_token: vec![RawInjectTarget::Header { name: "X-Access-Token", prefix: None }],
                    refresh_token: vec![],
                }),
                ..raw_refresh(None, None)
            })
        };
        assert!(build_auth_from_raw(&raw).is_ok());

        let raw = RawAuthConfig { sources: Some(vec![query("access_token")]), ..raw_auth() };
        assert!(build_auth_from_raw(&raw).is_ok(), "without refresh, nothing goes back");

        let prefixed = vec![RawTokenSource::Cookie { name: "op", prefix: Some("tk_") }];
        let raw = RawAuthConfig {
            sources: Some(prefixed.clone()),
            ..refreshing(raw_refresh(None, None))
        };
        assert!(build_auth_from_raw(&raw).unwrap_err().contains("cookie 'op' with a prefix"));

        let raw = RawAuthConfig {
            sources: Some(prefixed),
            ..refreshing(RawRefreshConfig {
                inject: Some(RawInjectConfig {
                    access_token: vec![cookie_target("op", None, None)],
                    refresh_token: vec![],
                }),
                ..raw_refresh(None, None)
            })
        };
        let cfg = build_auth_from_raw(&raw).unwrap();
        assert!(matches!(
            &cfg.inject_access_token_into,
            crate::middlewares::auth::Inject::To(d) if matches!(&d[0], crate::middlewares::auth::TokenDestination::Cookie { prefix: Some(p), .. } if p == "tk_")
        ));
    }

    #[test]
    fn static_keys_accept_any_base64_flavor() {
        let key = b"secret-key-for-tests-32-bytes!!\xfb\xff";
        for written in [
            "c2VjcmV0LWtleS1mb3ItdGVzdHMtMzItYnl0ZXMhIfv/",
            "c2VjcmV0LWtleS1mb3ItdGVzdHMtMzItYnl0ZXMhIfv_",
            "c2VjcmV0LWtleS1mb3ItdGVzdHMtMzItYnl0ZXMhIfv_\n",
        ] {
            assert_eq!(
                secret_key_bytes(&RawSecretValue::literal(written)).unwrap(),
                key,
                "{written:?}"
            );
        }

        assert_eq!(secret_key_bytes(&RawSecretValue::literal("a2V5")).unwrap(), b"key");
        assert_eq!(secret_key_bytes(&RawSecretValue::literal("a2V5MQ==")).unwrap(), b"key1");
        assert_eq!(secret_key_bytes(&RawSecretValue::literal("a2V5MQ")).unwrap(), b"key1");

        assert!(secret_key_bytes(&RawSecretValue::literal("not base64!")).is_err());
        assert!(secret_key_bytes(&RawSecretValue::literal("")).unwrap_err().contains("empty"));
    }

    fn secret_file(content: &[u8]) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), content).unwrap();
        file
    }

    fn file_secret(path: &str, format: Option<SecretFormat>) -> RawSecretValue<'_> {
        RawSecretValue { source: RawSecretSource::File(path), format }
    }

    #[test]
    fn secrets_decode_with_their_format() {
        let text = secret_file(b"s3cret\n");
        let text = text.path().to_str().unwrap();
        assert_eq!(file_secret(text, None).resolve().unwrap(), "s3cret");
        assert_eq!(file_secret(text, Some(SecretFormat::Utf8)).resolve().unwrap(), "s3cret");

        let standard = secret_file(b"+/8=\n");
        let standard = standard.path().to_str().unwrap();
        assert_eq!(
            file_secret(standard, Some(SecretFormat::Base64)).bytes(SecretFormat::Utf8).unwrap(),
            b"\xfb\xff"
        );
        assert!(file_secret(standard, Some(SecretFormat::Base64Url)).bytes(SecretFormat::Utf8).is_err());

        let url_safe = secret_file(b"-_8");
        let url_safe = url_safe.path().to_str().unwrap();
        assert_eq!(
            file_secret(url_safe, Some(SecretFormat::Base64Url)).bytes(SecretFormat::Utf8).unwrap(),
            b"\xfb\xff"
        );
        let err = file_secret(url_safe, Some(SecretFormat::Base64Url)).resolve().unwrap_err();
        assert!(err.contains("UTF-8"), "{err}");

        let wrapped = secret_file(b"czNj\ncmV0\n");
        let wrapped = wrapped.path().to_str().unwrap();
        assert_eq!(file_secret(wrapped, Some(SecretFormat::Base64)).resolve().unwrap(), "s3cret");

        let err = file_secret("/nonexistent/ophan-secret", None).resolve().unwrap_err();
        assert!(err.contains("/nonexistent/ophan-secret"), "{err}");

        let empty = secret_file(b"\n");
        let err = file_secret(empty.path().to_str().unwrap(), None).resolve().unwrap_err();
        assert!(err.contains("empty"), "{err}");

        let blank = secret_file(b"=\n");
        let err = file_secret(blank.path().to_str().unwrap(), Some(SecretFormat::Base64)).resolve().unwrap_err();
        assert!(err.contains("file(\""), "{err}");
    }

    #[test]
    fn static_keys_are_base64_unless_they_name_a_format() {
        let base64 = secret_file(b"a2V5");
        let base64 = base64.path().to_str().unwrap();
        assert_eq!(secret_key_bytes(&file_secret(base64, None)).unwrap(), b"key");
        assert_eq!(
            secret_key_bytes(&file_secret(base64, Some(SecretFormat::Utf8))).unwrap(),
            b"a2V5"
        );
    }

    #[test]
    fn auth_client_secret_from_missing_env_is_rejected() {
        let raw = RawAuthConfig {
            client_id: Some("edge"),
            client_secret: Some(RawSecretValue::env("OPHAN_TEST_UNSET_CLIENT_SECRET")),
            ..raw_auth()
        };

        let err = build_auth_from_raw(&raw).unwrap_err();
        assert!(err.contains("OPHAN_TEST_UNSET_CLIENT_SECRET"), "{err}");
    }

    #[test]
    fn invalid_exclude_pattern_is_a_clean_error() {
        let raw = RawWafConfig { exclude_paths: vec!["/safe/*", "{a"], ..Default::default() };

        let err = build_waf_from_raw(&raw).unwrap_err();
        assert!(err.contains("{a"), "{err}");
        assert!(err.contains("exclude_paths"), "{err}");
    }

    #[test]
    fn merged_overrides_propagate_invalid_patterns() {
        let waf_overrides = RawWafConfig { exclude_paths: vec!["/ok/**", "[z-a]"], ..Default::default() };
        let mut waf = WafConfig::default();

        let err = merge_waf_override(&mut waf, &waf_overrides).unwrap_err();
        assert!(err.contains("[z-a]"), "{err}");

        let limiter_overrides = RawLimiterConfig { exclude_paths: vec!["{a,{b}"], ..Default::default() };
        let mut limiter = LimiterConfig::default();

        let err = merge_limiter_override(&mut limiter, &limiter_overrides).unwrap_err();
        assert!(err.contains("{a,{b}"), "{err}");

        let auth_overrides = RawAuthConfig {
            exclude_paths: vec!["**/**/**/**/**/**/**"],
            ..Default::default()
        };
        let mut auth = build_auth_from_raw(&raw_auth()).unwrap();

        let err = merge_auth_override(&mut auth, &auth_overrides).unwrap_err();
        assert!(err.contains("wildcards") || err.contains("**"), "{err}");
    }
}
