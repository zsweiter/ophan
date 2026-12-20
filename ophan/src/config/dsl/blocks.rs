use std::{borrow::Cow, time::Duration};

use flatkit::sizes::ByteSize;

#[derive(Debug, Clone)]
pub struct EnvVar<'a>(pub Cow<'a, str>);

const FILE_SUFFIX: &str = "_FILE";

impl EnvVar<'_> {
    /// Value of the variable. `env("NAME")` falls back to the file named by `NAME_FILE`, and
    /// `env("NAME_FILE")` reads the file it names, as Docker and Kubernetes secrets are mounted.
    pub fn get_value(&self) -> Result<String, String> {
        self.resolve_with(|name| std::env::var(name).ok())
    }

    fn resolve_with(&self, lookup: impl Fn(&str) -> Option<String>) -> Result<String, String> {
        let name = self.0.as_ref();
        if name.ends_with(FILE_SUFFIX) {
            let path = lookup(name).ok_or_else(|| format!("environment variable '{name}' is not set"))?;
            return read_secret_file(&format!("'{name}'"), &path);
        }

        let file_var = format!("{name}{FILE_SUFFIX}");
        match (lookup(name), lookup(&file_var)) {
            (Some(_), Some(_)) => Err(format!("both '{name}' and '{file_var}' are set, set only one")),
            (Some(value), None) => Ok(value),
            (None, Some(path)) => read_secret_file(&format!("'{file_var}'"), &path),
            (None, None) => Err(format!("environment variable '{name}' is not set, nor '{file_var}'")),
        }
    }
}

fn read_secret_file(var: &str, path: &str) -> Result<String, String> {
    let content = std::fs::read_to_string(path).map_err(|e| format!("{var} names the file '{path}': {e}"))?;
    let value = content.trim_end_matches(['\r', '\n']);
    if value.is_empty() {
        return Err(format!("{var} names the file '{path}', which is empty"));
    }
    Ok(value.to_owned())
}

/// How the text of a secret encodes its bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SecretFormat {
    #[default]
    Utf8,
    /// Standard or URL-safe alphabet, with or without padding.
    Base64,
    /// URL-safe alphabet, with or without padding.
    Base64Url,
}

impl SecretFormat {
    pub fn parse(name: &str) -> Result<Self, String> {
        match name {
            "utf8" => Ok(Self::Utf8),
            "base64" => Ok(Self::Base64),
            "base64url" => Ok(Self::Base64Url),
            other => Err(format!("unknown secret format '{other}': use utf8, base64 or base64url")),
        }
    }

    fn decode(self, text: &str) -> Result<Vec<u8>, String> {
        use base64::Engine;
        use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};

        const CONFIG: GeneralPurposeConfig = GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent);
        const STANDARD: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::STANDARD, CONFIG);
        const URL_SAFE: GeneralPurpose = GeneralPurpose::new(&base64::alphabet::URL_SAFE, CONFIG);

        let compact: String = text.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        match self {
            Self::Utf8 => Ok(text.as_bytes().to_vec()),
            Self::Base64 => {
                let standard = compact.replace('-', "+").replace('_', "/");
                STANDARD.decode(standard).map_err(|e| format!("not valid base64: {e}"))
            },
            Self::Base64Url => URL_SAFE.decode(compact).map_err(|e| format!("not valid base64url: {e}")),
        }
    }
}

#[derive(Debug, Clone)]
pub enum RawSecretSource<'a> {
    Env(EnvVar<'a>),
    File(&'a str),
    Literal(&'a str),
}

/// A secret written inline, as `env("NAME"[, format])` or as `file("path"[, format])`.
#[derive(Debug, Clone)]
pub struct RawSecretValue<'a> {
    pub source: RawSecretSource<'a>,
    pub format: Option<SecretFormat>,
}

impl<'a> RawSecretValue<'a> {
    pub fn literal(value: &'a str) -> Self {
        Self { source: RawSecretSource::Literal(value), format: None }
    }

    pub fn env(name: &'a str) -> Self {
        Self {
            source: RawSecretSource::Env(EnvVar(Cow::Borrowed(name))),
            format: None,
        }
    }

    /// Where the secret comes from, for error messages.
    pub fn origin(&self) -> String {
        match &self.source {
            RawSecretSource::Env(env) => format!("env(\"{}\")", env.0),
            RawSecretSource::File(path) => format!("file(\"{path}\")"),
            RawSecretSource::Literal(_) => "the inline value".to_owned(),
        }
    }

    fn text(&self) -> Result<String, String> {
        match &self.source {
            RawSecretSource::Literal(value) => Ok((*value).to_owned()),
            RawSecretSource::Env(env) => env.get_value(),
            RawSecretSource::File(path) => read_secret_file("file()", path),
        }
    }

    /// The secret bytes, decoded with its format or with `default` when it names none.
    pub fn bytes(&self, default: SecretFormat) -> Result<Vec<u8>, String> {
        let bytes = self
            .format
            .unwrap_or(default)
            .decode(&self.text()?)
            .map_err(|e| format!("{}: {e}", self.origin()))?;
        if bytes.is_empty() {
            return Err(format!("{} is empty", self.origin()));
        }
        Ok(bytes)
    }

    /// The secret as text: its bytes, decoded with its format, must be UTF-8.
    pub fn resolve(&self) -> Result<String, String> {
        let bytes = self.bytes(SecretFormat::Utf8)?;
        String::from_utf8(bytes).map_err(|_| format!("{} does not decode to UTF-8 text", self.origin()))
    }
}

#[derive(Debug, Clone)]
pub struct RawConfig<'a> {
    pub master: RawMaster<'a>,
    pub gateways: Vec<(&'a str, RawGateway<'a>)>,
}

// ============================================================================
// MASTER
// ============================================================================

#[derive(Debug, Clone)]
pub struct RawMaster<'a> {
    pub name: &'a str,
    pub user: Option<&'a str>,
    pub workers: RawWorkers,
    pub pid: Option<&'a str>,
    pub max_open_files: Option<u64>,
    pub includes: Vec<&'a str>,
    pub log: Option<RawLog<'a>>,
    pub admin: Option<RawAdmin<'a>>,
    pub shutdown: Option<RawShutdown>,
    pub reload: Option<RawReload>,
    pub tracing: Option<RawTracing<'a>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawLog<'a> {
    pub format: Option<&'a str>,
    pub level: Option<&'a str>,
    pub output: Option<&'a str>,
    pub access_log: Option<RawAccessLog<'a>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawAccessLog<'a> {
    pub enabled: Option<bool>,
    pub output: Option<&'a str>,
}

/// `metrics` or `health` of the `admin` block: `false`, `true` (default path) or a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawAdminEndpoint<'a> {
    Enabled(bool),
    Path(&'a str),
}

#[derive(Debug, Clone, Default)]
pub struct RawAdmin<'a> {
    pub listen: Option<&'a str>,
    pub metrics: Option<RawAdminEndpoint<'a>>,
    pub health: Option<RawAdminEndpoint<'a>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawShutdown {
    pub drain_delay: Option<Duration>,
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone, Default)]
pub struct RawReload {
    /// `None` when the block sets `watch = false`.
    pub watch: Option<Option<Duration>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawTracing<'a> {
    pub propagate: Option<Vec<&'a str>>,
    pub otlp: Option<RawOtlp<'a>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawOtlp<'a> {
    pub endpoint: Option<&'a str>,
    pub sample: Option<f64>,
}

#[derive(Debug, Clone)]
pub enum RawWorkers {
    Auto,
    Count(usize),
}

// ============================================================================
// GATEWAY
// ============================================================================

#[derive(Debug, Clone)]
pub struct RawGateway<'a> {
    pub name: &'a str,
    pub listeners: Vec<RawListener<'a>>,
    pub upstreams: Vec<RawUpstream<'a>>,
    pub routes: Vec<RawRoute<'a>>,
    pub policies: Vec<RawPolicy<'a>>,
}

// ============================================================================
// LISTENERS & NETWORKING
// ============================================================================

#[derive(Debug, Clone)]
pub struct RawListener<'a> {
    pub name: &'a str,
    pub address: &'a str,
    pub protocols: Vec<&'a str>,
    pub tls: Option<RawTls<'a>>,
    pub permissions: Option<&'a str>,
    pub firewall: Option<RawFirewall<'a>>,
    pub trusted_proxies: Option<RawTrustedProxies<'a>>,
    /// Deprecated: superseded by `firewall` and `trusted_proxies`.
    pub network_policy: Option<RawNetworkPolicy<'a>>,
    pub limits: Option<RawListenerLimits>,
    pub timeouts: Option<RawListenerTimeouts>,
}

#[derive(Debug, Clone, Default)]
pub struct RawFirewall<'a> {
    pub allow: Vec<&'a str>,
    pub deny: Vec<&'a str>,
    /// Network interfaces where the XDP program also enforces the rules.
    pub ifaces: Vec<&'a str>,
}

#[derive(Debug, Clone, Default)]
pub struct RawTrustedProxies<'a> {
    pub allowed_ips: Vec<&'a str>,
    pub real_ip_header: Option<&'a str>,
    pub on_untrusted: Option<&'a str>,
    pub require_header: Option<RawRequiredHeader<'a>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawRequiredHeader<'a> {
    pub name: Option<&'a str>,
    pub value: Option<RawSecretValue<'a>>,
}

#[derive(Debug, Clone)]
pub struct RawTls<'a> {
    pub cert: &'a str,
    pub key: &'a str,
    pub versions: Vec<&'a str>,
    pub client_auth: Option<&'a str>,
    pub client_ca: Option<&'a str>,
    pub ciphers: Vec<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RawNetworkPolicy<'a> {
    pub allowed_ip_ranges: Vec<&'a str>,
    pub blocked_ip_ranges: Vec<&'a str>,
    pub real_ip_header: Option<&'a str>,
    pub proxy_allowed_ips: Option<Vec<&'a str>>,
    pub policy: Option<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RawListenerLimits {
    pub connections: Option<u64>,
    pub request_size: Option<ByteSize>,
    pub header_size: Option<ByteSize>,
}

#[derive(Debug, Clone)]
pub struct RawListenerTimeouts {
    pub idle: Option<Duration>,
    pub keepalive: Option<Duration>,
    pub header: Option<Duration>,
}

// ============================================================================
// UPSTREAMS
// ============================================================================

#[derive(Debug, Clone)]
pub struct RawUpstream<'a> {
    pub name: &'a str,
    pub balance_strategy: Option<&'a str>,
    pub static_servers: Vec<RawUpstreamServer<'a>>,
    pub tls: Option<RawUpstreamTls<'a>>,
    pub health_check: Option<RawHealthCheck<'a>>,
    pub discovery: Option<RawDiscovery<'a>>,
    // planed
    pub circuit_breaker: Option<RawCircuitBreaker>,
    pub registry: Option<RawRegistry<'a>>,
}

#[derive(Debug, Clone)]
pub struct RawUpstreamServer<'a> {
    pub endpoint: &'a str,
    pub weight: u16, // always 1 if not provided
    pub protocol: Option<&'a str>,
}

/// `tls { ... }` of an upstream: TLS (and mTLS) towards its servers.
#[derive(Debug, Clone, Default)]
pub struct RawUpstreamTls<'a> {
    pub sni: Option<&'a str>,
    pub verify: Option<bool>,
    pub ca: Option<&'a str>,
    pub cert: Option<&'a str>,
    pub key: Option<&'a str>,
    pub versions: Vec<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RawHealthCheck<'a> {
    pub path: Option<&'a str>,
    pub interval: Option<Duration>,
    pub timeout: Option<Duration>,
    pub healthy_threshold: Option<u32>,
    pub unhealthy_threshold: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct RawCircuitBreaker {
    pub consecutive_failures: Option<u32>,
    pub failure_statuses: Option<Vec<u16>>,
    pub ejection_time: Option<Duration>,
    pub max_ejection_time: Option<Duration>,
    pub max_ejection_percent: Option<u32>,
    pub max_requests: Option<u32>,
}

#[derive(Debug, Clone, Default)]
pub struct RawDiscovery<'a> {
    pub driver: Option<&'a str>,
    pub dns: Option<&'a str>,
    pub refresh_interval: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct RawRegistry<'a> {
    pub driver: &'a str,
    pub security: Option<RawRegistrySecurity<'a>>,
}

#[derive(Debug, Clone)]
pub enum RawRegistrySecurity<'a> {
    Mtls { cert: &'a str, key: &'a str, client_ca: &'a str },
    ApiKey { key: &'a str, algo: &'a str },
}

// ============================================================================
// ROUTES & GROUPS
// ============================================================================

#[derive(Debug, Clone)]
pub enum RawRoute<'a> {
    Path(RawPathRoute<'a>),
    Host(RawHostRoute<'a>),
}

#[derive(Debug, Clone)]
pub struct RawPathRoute<'a> {
    pub path: &'a str,
    pub hosts: Vec<&'a str>,
    pub methods: Vec<&'a str>,
    pub protocols: Vec<&'a str>,
    pub backend: RawBackend<'a>,
    pub timeouts: Option<RawRouteTimeouts>,
    pub streaming: Option<RawStreaming>,
    pub policies: Option<RawRoutePolicies<'a>>,
    pub rewrite: Option<RawUriRewrite<'a>>,
    pub headers: Option<RawHeaderStages<'a>>,
}

/// Route settings as written in a `route`, `host` or `match` block; `None` means unset.
#[derive(Debug, Clone, Default)]
pub struct RawRouteFields<'a> {
    pub hosts: Option<Vec<&'a str>>,
    pub methods: Option<Vec<&'a str>>,
    pub protocols: Option<Vec<&'a str>>,
    pub backend: Option<RawBackend<'a>>,
    pub static_config: Option<(RawStaticFlags, Vec<&'a str>)>,
    pub timeouts: Option<RawRouteTimeouts>,
    pub streaming: Option<RawStreaming>,
    pub policies: Option<RawRoutePolicies<'a>>,
    pub rewrite: Option<RawUriRewrite<'a>>,
    pub headers: Option<RawHeaderStages<'a>>,
}

impl<'a> RawRouteFields<'a> {
    /// The route for `path`, with `static_config` folded into a static backend.
    pub fn into_path_route(self, path: &'a str) -> Result<RawPathRoute<'a>, String> {
        let mut backend = self.backend.unwrap_or(RawBackend::Upstream(""));

        if let Some((flags, exclude_paths)) = self.static_config {
            let RawBackend::Static(ref mut sb) = backend else {
                return Err(format!("static_config requires a static backend in route '{path}'"));
            };

            sb.flags.listing = flags.listing.or(sb.flags.listing);
            sb.flags.dotfiles = flags.dotfiles.or(sb.flags.dotfiles);
            sb.flags.index = flags.index.or(sb.flags.index);
            sb.flags.symlinks = flags.symlinks.or(sb.flags.symlinks);
            sb.exclude_paths.extend(exclude_paths);
        }

        Ok(RawPathRoute {
            path,
            hosts: self.hosts.unwrap_or_default(),
            methods: self.methods.unwrap_or_default(),
            protocols: self.protocols.unwrap_or_default(),
            backend,
            timeouts: self.timeouts,
            streaming: self.streaming,
            policies: self.policies,
            rewrite: self.rewrite,
            headers: self.headers,
        })
    }

    /// These settings over the inherited `parent`.
    ///
    /// The backend (with its `static_config`), protocols, timeouts, streaming and rewrite
    /// are replaced as a whole. Policies are merged per kind and headers per name.
    fn over(self, parent: &Self) -> Self {
        let static_config = match self.backend {
            Some(_) => self.static_config,
            None => self.static_config.or_else(|| parent.static_config.clone()),
        };

        Self {
            hosts: self.hosts.or_else(|| parent.hosts.clone()),
            methods: self.methods.or_else(|| parent.methods.clone()),
            protocols: self.protocols.or_else(|| parent.protocols.clone()),
            backend: self.backend.or_else(|| parent.backend.clone()),
            static_config,
            timeouts: self.timeouts.or_else(|| parent.timeouts.clone()),
            streaming: self.streaming.or_else(|| parent.streaming.clone()),
            policies: RawRoutePolicies::merged(self.policies, parent.policies.as_ref()),
            rewrite: self.rewrite.or_else(|| parent.rewrite.clone()),
            headers: RawHeaderStages::merged(self.headers, parent.headers.as_ref()),
        }
    }
}

/// `host [..] { ... match "<methods> <path>" { ... } }`: routes of some hosts sharing settings.
#[derive(Debug, Clone)]
pub struct RawHostRoute<'a> {
    pub hosts: Vec<&'a str>,
    pub defaults: RawRouteFields<'a>,
    pub matches: Vec<RawMatchRoute<'a>>,
}

/// `match "GET|POST /path" { ... }`; without methods the path accepts every method.
#[derive(Debug, Clone)]
pub struct RawMatchRoute<'a> {
    pub pattern: &'a str,
    pub fields: RawRouteFields<'a>,
}

impl<'a> RawMatchRoute<'a> {
    /// Splits the pattern into its methods (empty for every method) and its path.
    pub fn methods_and_path(&self) -> Result<(Vec<&'a str>, &'a str), String> {
        let pattern = self.pattern.trim();

        let (methods, path) = match pattern.split_once(char::is_whitespace) {
            Some((methods, path)) => (methods.split('|').map(str::trim).collect::<Vec<_>>(), path.trim()),
            None => (Vec::new(), pattern),
        };

        if !path.starts_with('/') {
            return Err(format!(
                "match '{}': expected \"<METHOD|METHOD> /path\" or \"/path\"",
                self.pattern
            ));
        }

        if let Some(method) = methods.iter().find(|m| m.is_empty() || !m.bytes().all(|b| b.is_ascii_uppercase())) {
            return Err(format!("match '{}': invalid method '{method}'", self.pattern));
        }

        Ok((methods, path))
    }
}

impl<'a> RawHostRoute<'a> {
    /// The path routes this block declares: one per `match`, or a `/*` route when the
    /// block has none. Every route inherits the block settings.
    pub fn expand(&self) -> Result<Vec<RawPathRoute<'a>>, String> {
        let mut defaults = self.defaults.clone();
        defaults.hosts = Some(self.hosts.clone());

        if self.matches.is_empty() {
            return defaults.into_path_route("/*").map(|route| vec![route]);
        }

        self.matches
            .iter()
            .map(|m| {
                let (methods, path) = m.methods_and_path()?;
                let mut fields = m.fields.clone().over(&defaults);
                if !methods.is_empty() {
                    fields.methods = Some(methods);
                }
                fields.into_path_route(path)
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub enum RawBackend<'a> {
    Upstream(&'a str),
    Static(RawStaticBackend<'a>),
}

#[derive(Debug, Clone)]
pub struct RawStaticBackend<'a> {
    pub root: &'a str,
    pub flags: RawStaticFlags,
    pub exclude_paths: Vec<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RawStaticFlags {
    pub listing: Option<bool>,
    pub dotfiles: Option<bool>,
    pub index: Option<bool>,
    pub symlinks: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct RawRouteTimeouts {
    pub connect: Option<Duration>,
    pub read: Option<Duration>,
    pub send: Option<Duration>,
    pub tunnel: Option<Duration>,
}

#[derive(Debug, Clone)]
pub struct RawStreaming {
    pub buffering: Option<bool>,
    pub chunked: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct RawUriRewrite<'a> {
    pub path: Option<&'a str>,
    pub strip_prefix: Option<&'a str>,
    pub strip_suffix: Option<&'a str>,
    pub replaces: Vec<(&'a str, &'a str)>,
    pub trailing_slash: Option<&'a str>,
}

#[derive(Debug, Clone, Default)]
pub struct RawHeadersOps<'a> {
    pub set: Vec<(&'a str, &'a str)>,
    pub append: Vec<(&'a str, &'a str)>,
    pub remove: Vec<&'a str>,
}

/// `headers { ... }`: the rules of each stage of the exchange.
#[derive(Debug, Clone, Default)]
pub struct RawHeaderStages<'a> {
    pub request_ingress: RawHeadersOps<'a>,
    pub request_upstream: RawHeadersOps<'a>,
    pub response_origin: RawHeadersOps<'a>,
    pub response_egress: RawHeadersOps<'a>,
}

impl RawHeadersOps<'_> {
    /// Header rules declared at a nested level over the ones it inherits: the parent's
    /// rules for headers this level sets or removes are dropped, and the parent's
    /// appended values are kept before this level's.
    fn over(mut self, parent: &Self) -> Self {
        let named = |list: &[&str], name: &str| list.iter().any(|n| n.eq_ignore_ascii_case(name));
        let own_set: Vec<&str> = self.set.iter().map(|(name, _)| *name).collect();
        let replaced = |name: &str| named(&own_set, name) || named(&self.remove, name);

        let inherited_set = parent.set.iter().filter(|(name, _)| !replaced(name)).cloned().collect::<Vec<_>>();
        let inherited_append = parent.append.iter().filter(|(name, _)| !replaced(name)).cloned().collect::<Vec<_>>();
        let inherited_remove = parent.remove.iter().filter(|name| !replaced(name)).copied().collect::<Vec<_>>();

        self.set.splice(0..0, inherited_set);
        self.append.splice(0..0, inherited_append);
        self.remove.splice(0..0, inherited_remove);
        self
    }
}

impl RawHeaderStages<'_> {
    fn merged(own: Option<Self>, parent: Option<&Self>) -> Option<Self> {
        match (own, parent) {
            (own, None) => own,
            (None, Some(parent)) => Some(parent.clone()),
            (Some(own), Some(parent)) => Some(Self {
                request_ingress: own.request_ingress.over(&parent.request_ingress),
                request_upstream: own.request_upstream.over(&parent.request_upstream),
                response_origin: own.response_origin.over(&parent.response_origin),
                response_egress: own.response_egress.over(&parent.response_egress),
            }),
        }
    }
}

// ============================================================================
// ROUTE POLICY INVOCATIONS / OVERRIDES
// ============================================================================

#[derive(Debug, Clone)]
pub struct RawRoutePolicies<'a> {
    pub auth: Option<RawRouteAction<'a, RawAuthConfig<'a>>>,
    pub cors: Option<RawRouteAction<'a, RawCorsConfig<'a>>>,
    pub waf: Option<RawRouteAction<'a, RawWafConfig<'a>>>,
    pub limiter: Option<RawRouteAction<'a, RawLimiterConfig<'a>>>,
    pub helmet: Option<RawRouteAction<'a, RawHelmetConfig<'a>>>,
}

impl RawRoutePolicies<'_> {
    /// `own` over `parent`, kind by kind: a kind `own` sets, `off` included, replaces the parent's.
    fn merged(own: Option<Self>, parent: Option<&Self>) -> Option<Self> {
        match (own, parent) {
            (own, None) => own,
            (None, Some(parent)) => Some(parent.clone()),
            (Some(own), Some(parent)) => Some(Self {
                auth: own.auth.or_else(|| parent.auth.clone()),
                cors: own.cors.or_else(|| parent.cors.clone()),
                waf: own.waf.or_else(|| parent.waf.clone()),
                limiter: own.limiter.or_else(|| parent.limiter.clone()),
                helmet: own.helmet.or_else(|| parent.helmet.clone()),
            }),
        }
    }
}

#[derive(Debug, Clone)]
pub enum RawRouteAction<'a, T> {
    Ref(&'a str),
    Extends {
        base: &'a str,
        overrides: T,
    },
    Inline(T),
    /// `<policy> = off`: no policy of this kind, overriding an inherited one.
    Off,
}

impl<T> RawRouteAction<'_, T> {
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }
}

// ============================================================================
// GLOBAL POLICIES
// ============================================================================

#[derive(Debug, Clone)]
pub enum RawPolicy<'a> {
    Auth { name: &'a str, config: RawAuthConfig<'a> },
    Limiter { name: &'a str, config: RawLimiterConfig<'a> },
    Cors { name: &'a str, config: RawCorsConfig<'a> },
    Helmet { name: &'a str, config: RawHelmetConfig<'a> },
    Waf { name: &'a str, config: RawWafConfig<'a> },
}

impl<'a> RawPolicy<'a> {
    pub fn name(&self) -> &'a str {
        match self {
            RawPolicy::Auth { name, .. } => name,
            RawPolicy::Limiter { name, .. } => name,
            RawPolicy::Cors { name, .. } => name,
            RawPolicy::Helmet { name, .. } => name,
            RawPolicy::Waf { name, .. } => name,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct RawAuthConfig<'a> {
    pub issuer: Option<&'a str>,
    pub audiences: Vec<&'a str>,
    /// Set when the audiences came from the deprecated `audience = "…"` field.
    pub audience_legacy: bool,
    pub client_id: Option<&'a str>,
    pub client_secret: Option<RawSecretValue<'a>>,
    pub mode: Option<RawAuthMode<'a>>,
    pub dpop_proof: Option<&'a str>,
    pub sources: Option<Vec<RawTokenSource<'a>>>,
    pub refresh: Option<RawRefreshConfig<'a>>,
    pub exclude_paths: Vec<&'a str>,
}

#[derive(Debug, Clone)]
pub enum RawAuthMode<'a> {
    Jwks {
        uri: Option<&'a str>,
        ttl: Option<Duration>,
        algorithms: Vec<&'a str>,
    },
    Oidc {
        discovery_url: Option<&'a str>,
        ttl: Option<Duration>,
    },
    Static {
        secret_key: RawSecretValue<'a>,
        alg: &'a str,
    },
}

#[derive(Debug, Clone)]
pub enum RawTokenSource<'a> {
    Header { name: &'a str, prefix: Option<&'a str> },
    Cookie { name: &'a str, prefix: Option<&'a str> },
    QueryParam { name: &'a str, prefix: Option<&'a str> },
}

#[derive(Debug, Clone)]
pub struct RawRefreshConfig<'a> {
    pub enabled: Option<bool>,
    pub endpoint: Option<&'a str>,
    pub dpop_header: Option<&'a str>,
    pub sources: Option<RawTokenSource<'a>>,
    pub inject: Option<RawInjectConfig<'a>>,
}

#[derive(Debug, Clone)]
pub struct RawInjectConfig<'a> {
    pub access_token: Vec<RawInjectTarget<'a>>,
    pub refresh_token: Vec<RawInjectTarget<'a>>,
}

#[derive(Debug, Clone)]
pub enum RawInjectTarget<'a> {
    Header { name: &'a str, prefix: Option<&'a str> },
    Cookie(RawCookieConfig<'a>),
}

#[derive(Debug, Clone)]
pub struct RawCookieConfig<'a> {
    pub name: &'a str,
    pub prefix: Option<&'a str>,
    pub path: Option<&'a str>,
    pub domain: Option<&'a str>,
    pub http_only: Option<bool>,
    pub secure: Option<bool>,
    pub same_site: Option<&'a str>,
}

// --- LIMITER ---

#[derive(Debug, Clone, Default)]
pub struct RawLimiterConfig<'a> {
    pub rate: Option<(u64, Duration)>, // request/per
    pub burst: Option<u64>,
    pub identifier: Option<&'a str>,
    pub strategy: Option<&'a str>,
    pub exclude_paths: Vec<&'a str>,
    pub key_seed: Option<RawSecretValue<'a>>,
}

#[derive(Debug, Clone, Default)]
pub struct RawCorsConfig<'a> {
    pub allow_origins: Vec<&'a str>,
    pub allow_methods: Vec<&'a str>,
    pub allow_headers: Vec<&'a str>,
    pub expose_headers: Vec<&'a str>,
    pub allow_credentials: Option<bool>,
    pub max_age: Option<Duration>,
    pub exclude_paths: Vec<&'a str>,
}

#[derive(Debug, Clone, Default)]
pub struct RawHelmetConfig<'a> {
    pub target: Option<&'a str>,
    pub level: Option<&'a str>,
}

#[derive(Debug, Clone, Default)]
pub struct RawWafConfig<'a> {
    pub mode: Option<&'a str>,
    pub ruleset: Option<&'a str>,
    pub max_body_size: Option<ByteSize>,
    pub anomaly_threshold: Option<u32>,
    pub rules: Vec<RawWafRule<'a>>,
    pub exclude_paths: Vec<&'a str>,
}

#[derive(Debug, Clone)]
pub struct RawWafRule<'a> {
    pub name: &'a str,
    pub phase: &'a str,
    pub action: &'a str,
    pub score: Option<u32>,
    pub when: &'a str, // Logical condition string parsed during evaluation
    pub message: Option<&'a str>,
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn resolve(name: &str, vars: &[(&str, &str)]) -> Result<String, String> {
        let vars: HashMap<String, String> = vars.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        EnvVar(Cow::Borrowed(name)).resolve_with(|n| vars.get(n).cloned())
    }

    fn secret_file(content: &str) -> tempfile::NamedTempFile {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), content).unwrap();
        file
    }

    #[test]
    fn env_reads_the_variable() {
        assert_eq!(resolve("SECRET", &[("SECRET", "s3cret")]).unwrap(), "s3cret");
    }

    #[test]
    fn env_falls_back_to_the_file_variable() {
        let file = secret_file("from-file\n");
        let path = file.path().to_str().unwrap();
        assert_eq!(resolve("SECRET", &[("SECRET_FILE", path)]).unwrap(), "from-file");
    }

    #[test]
    fn env_with_file_suffix_reads_the_file() {
        let file = secret_file("mounted\r\n");
        let path = file.path().to_str().unwrap();
        assert_eq!(resolve("SECRET_FILE", &[("SECRET_FILE", path)]).unwrap(), "mounted");
    }

    #[test]
    fn env_rejects_both_forms_at_once() {
        let file = secret_file("x");
        let path = file.path().to_str().unwrap();
        let err = resolve("SECRET", &[("SECRET", "a"), ("SECRET_FILE", path)]).unwrap_err();
        assert!(err.contains("SECRET_FILE"), "{err}");
    }

    #[test]
    fn env_errors_name_the_problem() {
        let err = resolve("SECRET", &[]).unwrap_err();
        assert!(err.contains("'SECRET'") && err.contains("'SECRET_FILE'"), "{err}");

        let err = resolve("SECRET", &[("SECRET_FILE", "/nonexistent/ophan-secret")]).unwrap_err();
        assert!(err.contains("/nonexistent/ophan-secret"), "{err}");

        let empty = secret_file("\n");
        let err = resolve("SECRET_FILE", &[("SECRET_FILE", empty.path().to_str().unwrap())]).unwrap_err();
        assert!(err.contains("empty"), "{err}");
    }

    #[test]
    fn env_keeps_inner_whitespace() {
        let file = secret_file("  spaced value  \n");
        let path = file.path().to_str().unwrap();
        assert_eq!(resolve("SECRET_FILE", &[("SECRET_FILE", path)]).unwrap(), "  spaced value  ");
    }
}
