mod challenge;
mod context;

use std::net::IpAddr;
use std::time::Duration;

use flatkit::matchers::PathMatcherSet;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header, header::InvalidHeaderName};
use ophan_auth::{
    AuthConfig as InnerAuthConfig, AuthService, Claims, DPoPRequestContext, DpopPolicy, DpopRefresh, JwtValidator, OAuthClient,
    RawToken, TokenType,
};
use ophan_net::{
    http::{
        client,
        cookies::{self, Cookie},
    },
    proxy::{RequestParts, ResponseParts},
};

use crate::{
    gateway::{ErrorKind, GatewayError},
    middlewares::{FilterAction, PolicyScope},
};

pub use challenge::AuthChallenge;
pub use context::{AuthContext, RefreshedTokens};

/// RFC 9449 §4.1: header carrying the DPoP proof.
const DPOP_HEADER: HeaderName = HeaderName::from_static("dpop");

/// Header carrying the proof a client signed for the token endpoint, to refresh a DPoP session.
pub const DEFAULT_DPOP_REFRESH_HEADER: HeaderName = HeaderName::from_static("dpop-refresh");

/// Response header a refreshed access token goes back in when it came in `Authorization`,
/// which is a request header only.
pub const ACCESS_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-access-token");

/// Response header a refreshed refresh token goes back in when it came in `Authorization`.
pub const REFRESH_TOKEN_HEADER: HeaderName = HeaderName::from_static("x-refresh-token");

/// Least time between two warnings about a cookie the client sent more than once.
const DUPLICATE_COOKIE_WARNING_INTERVAL: Duration = Duration::from_secs(60);

/// Total timeout for requests to identity providers.
const IDP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// Connection timeout for requests to identity providers.
const IDP_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

/// Defines where a token should be extracted from.
///
/// For header sources, `prefix` is an authentication scheme (RFC 7235):
/// it is matched case-insensitively and any amount of whitespace may
/// separate it from the credentials.
#[derive(Debug, Clone)]
pub enum TokenSource {
    Header { name: HeaderName, prefix: Option<String> },
    Cookie { name: String, prefix: Option<String> },
    QueryParam { name: String, prefix: Option<String> },
}

impl TokenSource {
    /// Standard Authorization: Bearer <token>.
    pub fn bearer() -> Self {
        Self::Header { name: header::AUTHORIZATION, prefix: Some("Bearer ".into()) }
    }

    /// Authorization: DPoP <token> (RFC 9449 §7.1).
    pub fn dpop_token() -> Self {
        Self::Header { name: header::AUTHORIZATION, prefix: Some("DPoP ".into()) }
    }

    /// Token sources without a `sources` block: `Authorization` with the `Bearer` or the
    /// `DPoP` scheme. The DPoP policy decides which of them is accepted.
    pub fn defaults() -> Box<[Self]> {
        Box::new([Self::bearer(), Self::dpop_token()])
    }

    /// DPoP proof header.
    pub fn dpop() -> Self {
        Self::Header { name: DPOP_HEADER, prefix: None }
    }

    /// Default refresh token cookie.
    pub fn refresh() -> Self {
        Self::Cookie { name: "refresh_token".into(), prefix: None }
    }

    /// Header source for a configured header name.
    pub fn header(name: &str, prefix: Option<&str>) -> Result<Self, InvalidHeaderName> {
        Ok(Self::Header {
            name: HeaderName::from_bytes(name.as_bytes())?,
            prefix: prefix.map(str::to_owned),
        })
    }

    /// Where a refreshed token goes back to the client when it came from this source: the
    /// same cookie, the same header, or `instead_of_authorization` for `Authorization`.
    /// `None` for a query parameter and a cookie with a prefix, which have no response
    /// counterpart.
    pub fn mirror(&self, instead_of_authorization: HeaderName) -> Option<TokenDestination> {
        match self {
            Self::Header { name, .. } if *name == header::AUTHORIZATION => {
                Some(TokenDestination::Header { name: instead_of_authorization, prefix: None })
            },
            Self::Header { name, prefix } => Some(TokenDestination::Header { name: name.clone(), prefix: prefix.clone() }),
            Self::Cookie { name, prefix: None } => Some(TokenDestination::cookie(name.clone())),
            Self::Cookie { .. } | Self::QueryParam { .. } => None,
        }
    }

    /// The prefix of this source when it is a header named `name`.
    fn header_prefix(&self, name: &HeaderName) -> Option<&str> {
        match self {
            Self::Header { name: source, prefix } if source == name => prefix.as_deref(),
            _ => None,
        }
    }

    /// The prefix of this source when it is a cookie named `name`.
    fn cookie_prefix(&self, name: &str) -> Option<&str> {
        match self {
            Self::Cookie { name: source, prefix } if source == name => prefix.as_deref(),
            _ => None,
        }
    }

    /// How the source reads in configuration errors.
    fn describe(&self) -> String {
        match self {
            Self::Header { name, .. } => format!("header '{name}'"),
            Self::Cookie { name, prefix: Some(_) } => format!("cookie '{name}' with a prefix"),
            Self::Cookie { name, .. } => format!("cookie '{name}'"),
            Self::QueryParam { name, .. } => format!("query parameter '{name}'"),
        }
    }
}

impl Default for TokenSource {
    fn default() -> Self {
        Self::bearer()
    }
}

/// Defines where refreshed tokens should be injected.
#[derive(Debug, Clone, PartialEq)]
pub enum TokenDestination {
    Header {
        name: HeaderName,
        /// Authentication scheme written before the token, separated by one space.
        prefix: Option<String>,
    },
    Cookie {
        name: String,
        /// Written right before the token.
        prefix: Option<String>,
        path: String,
        /// `Domain` attribute; `None` keeps the cookie on the host that answered.
        domain: Option<String>,
        secure: bool,
        http_only: bool,
        same_site: cookies::SameSite,
    },
}

impl TokenDestination {
    /// A host-only `Secure`, `HttpOnly`, `SameSite=Strict` cookie on path `/`.
    pub fn cookie(name: impl Into<String>) -> Self {
        Self::Cookie {
            name: name.into(),
            prefix: None,
            path: "/".into(),
            domain: None,
            secure: true,
            http_only: true,
            same_site: cookies::SameSite::Strict,
        }
    }

    /// A response header carrying the bare token.
    pub fn header(name: HeaderName) -> Self {
        Self::Header { name, prefix: None }
    }

    /// Takes the prefix of the source with the same kind and name, when it names none: what
    /// goes back is read the same way on the next request.
    fn inherit_prefix<'s>(&mut self, mut sources: impl Iterator<Item = &'s TokenSource>) {
        match self {
            Self::Header { name, prefix: prefix @ None } => {
                *prefix = sources.find_map(|source| source.header_prefix(name)).map(str::to_owned);
            },
            Self::Cookie { name, prefix: prefix @ None, .. } => {
                *prefix = sources.find_map(|source| source.cookie_prefix(name)).map(str::to_owned);
            },
            _ => {},
        }
    }
}

/// Where a refreshed token is sent back to the client.
#[derive(Debug, Clone, PartialEq)]
pub enum Inject {
    /// Back the way it came: the source it was read from (see [`TokenSource::mirror`]).
    Mirror,
    /// The configured destinations.
    To(Box<[TokenDestination]>),
}

/// Successful authentication result.
#[derive(Debug, Clone)]
pub struct Authentication {
    /// Authenticated user claims.
    pub claims: Claims,

    /// Newly issued tokens, if the session was refreshed.
    pub refresh: Option<RefreshedTokens>,
}

#[derive(Debug, Clone)]
pub struct AuthConfig {
    pub client: InnerAuthConfig,

    /// Locations used to search for access tokens.
    pub sources: Box<[TokenSource]>,

    /// Optional refresh token source.
    pub refresh_sources: Option<TokenSource>,

    /// DPoP proof source. When `None`, the `DPoP` header is used unless the
    /// DPoP policy is disabled.
    pub dpop_source: Option<TokenSource>,

    /// Header carrying the proof for the token endpoint that refreshes an expired DPoP session.
    pub dpop_refresh_header: HeaderName,

    /// Where to inject a refreshed access token.
    pub inject_access_token_into: Inject,

    /// Where to inject a refreshed refresh token.
    pub inject_refresh_token_into: Inject,

    /// Where each source of `sources` sends a refreshed access token back, by index: set by
    /// [`Self::prepare`].
    pub access_mirrors: Box<[Option<TokenDestination>]>,

    /// Where the refresh source sends a refreshed refresh token back: set by [`Self::prepare`].
    pub refresh_mirror: Option<TokenDestination>,

    /// Optional access token cookie lifetime override.
    pub token_ttl: Option<Duration>,

    /// Refresh token cookie lifetime used when the provider does not report
    /// `refresh_expires_in`. When `None`, a session cookie is issued.
    pub refresh_token_ttl: Option<Duration>,

    pub skip_patterns: Option<PathMatcherSet>,
}

impl AuthConfig {
    fn refresh_enabled(&self) -> bool {
        self.client.oauth_client.as_ref().is_some_and(|c| c.refresh_flow_enabled)
    }

    /// Completes the configuration once its sources and `inject` are known: computes where
    /// each source sends a refreshed token back, gives `inject` destinations the prefix of the
    /// source with their name, and, with the refresh flow on, checks that every token that may
    /// be refreshed has somewhere to go back to.
    pub fn prepare(&mut self) -> Result<(), String> {
        self.access_mirrors = self.sources.iter().map(|source| source.mirror(ACCESS_TOKEN_HEADER)).collect();
        self.refresh_mirror = self.refresh_sources.as_ref().and_then(|source| source.mirror(REFRESH_TOKEN_HEADER));

        if let Inject::To(destinations) = &mut self.inject_access_token_into {
            for destination in destinations.iter_mut() {
                destination.inherit_prefix(self.sources.iter());
            }
        }
        if let Inject::To(destinations) = &mut self.inject_refresh_token_into {
            for destination in destinations.iter_mut() {
                destination.inherit_prefix(self.refresh_sources.iter());
            }
        }

        if !self.refresh_enabled() {
            return Ok(());
        }

        if self.inject_access_token_into == Inject::Mirror
            && let Some(index) = self.access_mirrors.iter().position(Option::is_none)
        {
            return Err(format!(
                "auth: refresh: the access token can come from the {}, which cannot carry a refreshed token back: set inject.access_token",
                self.sources[index].describe()
            ));
        }

        if self.inject_refresh_token_into == Inject::Mirror
            && self.refresh_mirror.is_none()
            && let Some(source) = &self.refresh_sources
        {
            return Err(format!(
                "auth: refresh: the refresh token comes from the {}, which cannot carry a refreshed token back: set inject.refresh_token",
                source.describe()
            ));
        }

        Ok(())
    }

    /// Index of the source the access token of a refreshed request was read from, or the
    /// first source when the request carried none.
    fn access_index(refreshed: &RefreshedTokens) -> usize {
        refreshed.access_source.unwrap_or(0)
    }

    fn access_destinations(&self, refreshed: &RefreshedTokens) -> &[TokenDestination] {
        match &self.inject_access_token_into {
            Inject::To(destinations) => destinations,
            Inject::Mirror => self
                .access_mirrors
                .get(Self::access_index(refreshed))
                .and_then(Option::as_ref)
                .map_or(&[], std::slice::from_ref),
        }
    }

    fn refresh_destinations(&self) -> &[TokenDestination] {
        match &self.inject_refresh_token_into {
            Inject::To(destinations) => destinations,
            Inject::Mirror => self.refresh_mirror.as_slice(),
        }
    }

    /// Puts the refreshed access token where the request carried the expired one, so the
    /// upstream sees the token its claims come from. A DPoP request loses its access token and
    /// proof instead: the client signed the proof for the expired token (`ath`), so the pair
    /// cannot be passed on, and the upstream reads the claims from `X-User-Claims`.
    pub fn forward_refreshed(&self, request: &mut RequestParts, refreshed: &RefreshedTokens) -> pingora::Result<()> {
        let Some(source) = self.sources.get(Self::access_index(refreshed)) else {
            return Ok(());
        };

        if refreshed.dpop {
            match source {
                TokenSource::Header { name, .. } => {
                    request.remove_header(name);
                },
                TokenSource::Cookie { name, .. } => set_request_cookie(request, name, None)?,
                TokenSource::QueryParam { .. } => {},
            }
            request.remove_header(&DPOP_HEADER);
            if let Some(TokenSource::Header { name, .. }) = &self.dpop_source {
                request.remove_header(name);
            }
            return Ok(());
        }

        match source {
            TokenSource::Header { name, prefix } => {
                if let Some(value) = scheme_header_value(prefix.as_deref(), &refreshed.access_token) {
                    request.insert_header(name.clone(), value)?;
                }
            },
            TokenSource::Cookie { name, prefix } => {
                set_request_cookie(request, name, Some((prefix.as_deref(), &refreshed.access_token)))?
            },
            TokenSource::QueryParam { .. } => {},
        }

        Ok(())
    }
}

/// `<scheme> <token>`, or the bare token without a scheme, built in one buffer. The scheme is
/// trimmed, so `"Token"` and `"Token "` write the same value.
fn scheme_header_value(scheme: Option<&str>, token: &str) -> Option<HeaderValue> {
    let scheme = scheme.map(|s| s.trim_matches(AuthMiddleware::is_auth_whitespace)).filter(|s| !s.is_empty());
    let Some(scheme) = scheme else {
        return HeaderValue::from_str(token).ok();
    };

    let mut value = Vec::with_capacity(scheme.len() + 1 + token.len());
    value.extend_from_slice(scheme.as_bytes());
    value.push(b' ');
    value.extend_from_slice(token.as_bytes());

    HeaderValue::from_maybe_shared(bytes::Bytes::from(value)).ok()
}

/// `prefix` and `token` as one cookie value; borrows `token` when there is no prefix.
fn prefixed<'a>(prefix: Option<&str>, token: &'a str) -> std::borrow::Cow<'a, str> {
    match prefix {
        Some(prefix) => {
            let mut value = String::with_capacity(prefix.len() + token.len());
            value.push_str(prefix);
            value.push_str(token);
            std::borrow::Cow::Owned(value)
        },
        None => std::borrow::Cow::Borrowed(token),
    }
}

/// Rewrites the `Cookie` header of `request` into a single field without cookie `name`, then
/// with `name=<prefix><token>` when `value` is given. The field is built in one buffer.
fn set_request_cookie(request: &mut RequestParts, name: &str, value: Option<(Option<&str>, &str)>) -> pingora::Result<()> {
    let capacity = request.headers.get_all(header::COOKIE).iter().map(|v| v.len() + 2).sum::<usize>()
        + value.map_or(0, |(prefix, token)| name.len() + 1 + prefix.map_or(0, str::len) + token.len());
    let mut field = Vec::with_capacity(capacity);

    let kept = request
        .headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b';'))
        .map(<[u8]>::trim_ascii)
        .filter(|pair| !pair.is_empty())
        .filter(|pair| pair.split(|&b| b == b'=').next().is_none_or(|key| key.trim_ascii() != name.as_bytes()));
    for pair in kept {
        if !field.is_empty() {
            field.extend_from_slice(b"; ");
        }
        field.extend_from_slice(pair);
    }

    if let Some((prefix, token)) = value {
        if !field.is_empty() {
            field.extend_from_slice(b"; ");
        }
        field.extend_from_slice(name.as_bytes());
        field.push(b'=');
        field.extend_from_slice(prefix.unwrap_or_default().as_bytes());
        field.extend_from_slice(token.as_bytes());
    }

    request.remove_header(&header::COOKIE);
    if field.is_empty() {
        return Ok(());
    }

    match HeaderValue::from_maybe_shared(bytes::Bytes::from(field)) {
        Ok(value) => request.insert_header(header::COOKIE, value),
        Err(_) => Ok(()),
    }
}

pub struct AuthMiddleware {
    auth_service: AuthService,
}

impl Default for AuthMiddleware {
    fn default() -> Self {
        Self::new()
    }
}

impl AuthMiddleware {
    pub fn new() -> Self {
        let http_client = client::Client::builder()
            .tls()
            .timeout(IDP_REQUEST_TIMEOUT)
            .connect_timeout(IDP_CONNECT_TIMEOUT)
            .build();

        Self {
            auth_service: AuthService::new(OAuthClient::new(http_client), JwtValidator::new()),
        }
    }

    /// Authenticates `request`, assuming the client used the scheme of the
    /// request URI, or `https` when the URI carries none.
    ///
    /// Prefer [`Self::on_request_with_scheme`] when the scheme is known.
    pub async fn on_request(&self, request: &RequestParts, config: &AuthConfig, ctx: &mut PolicyScope<'_>) -> FilterAction {
        let scheme = request.uri.scheme_str().unwrap_or("https");
        self.on_request_with_scheme(request, scheme, config, ctx).await
    }

    /// Authenticates `request`. `scheme` is the scheme the client used to
    /// reach the gateway (e.g. `https` for TLS connections), which DPoP
    /// proofs are bound to.
    pub async fn on_request_with_scheme(
        &self,
        request: &RequestParts,
        scheme: &str,
        config: &AuthConfig,
        ctx: &mut PolicyScope<'_>,
    ) -> FilterAction {
        if let Some(skip_pattern) = config.skip_patterns.as_ref()
            && skip_pattern.is_match(request.uri.path().as_bytes())
        {
            return FilterAction::Continue;
        }

        match self.authenticate_request(request, scheme, config, Some(ctx.client_addr)).await {
            Ok(auth) => {
                ctx.policies.auth = Some(Box::new(AuthContext::new(auth.claims, auth.refresh)));

                FilterAction::Continue
            },

            Err(refusal) => {
                ctx.policies.auth = None;
                ctx.policies.auth_challenge = refusal.challenge.map(Box::new);

                FilterAction::Reject(refusal.error.kind.into())
            },
        }
    }

    pub fn prepare_response(&self, res: &mut ResponseParts, config: &AuthConfig, auth: &AuthContext) {
        let Some(ref refreshed) = auth.refresh else {
            return;
        };

        let access_token_ttl = config.token_ttl.or(refreshed.expires_in);
        for target in config.access_destinations(refreshed) {
            inject_token(res, target, &refreshed.access_token, access_token_ttl);
        }

        if let Some(refresh_token) = refreshed.refresh_token.as_deref() {
            let refresh_token_ttl = refreshed.refresh_expires_in.or(config.refresh_token_ttl);
            for target in config.refresh_destinations() {
                inject_token(res, target, refresh_token, refresh_token_ttl);
            }
        }
    }

    async fn authenticate_request(
        &self,
        request: &RequestParts,
        scheme: &str,
        config: &AuthConfig,
        principal: Option<IpAddr>,
    ) -> Result<Authentication, Refusal> {
        let tokens = Self::extract_request_tokens(&request.headers, &request.uri, config);

        let Some(access_token) = tokens.access_token else {
            return match tokens.refresh_token {
                Some(refresh) => self.refresh_session(config, &tokens, refresh, principal).await,
                None => Err(Refusal::auth(config, &tokens, &ophan_auth::Error::MissingToken, None)),
            };
        };

        let raw_token = RawToken { token: access_token, ttype: tokens.access_token_type.clone() };

        match self
            .auth_service
            .authenticate(&config.client, raw_token, Self::proof_context(request, scheme, &tokens))
            .await
        {
            Ok(claims) => Ok(Authentication { claims, refresh: None }),

            Err(err) if err.is_refreshable() => match tokens.refresh_token {
                Some(refresh) if tokens.access_token_type == TokenType::DPoP => {
                    self.refresh_dpop_session(request, scheme, config, &tokens, refresh, err, principal).await
                },
                Some(refresh) => self.refresh_session(config, &tokens, refresh, principal).await,
                None => Err(Refusal::auth(config, &tokens, &err, None)),
            },

            Err(err) => Err(Refusal::auth(config, &tokens, &err, None)),
        }
    }

    fn proof_context<'a>(request: &'a RequestParts, scheme: &'a str, tokens: &RequestTokens<'a>) -> DPoPRequestContext<'a> {
        DPoPRequestContext {
            dpop_proof: tokens.dpop_proof,
            method: request.method.as_str(),
            scheme,
            authority: Self::request_authority(request),
            path: request.uri.path(),
            nonce: None,
        }
    }

    /// Refreshes a Bearer session, or one presented without an access token.
    async fn refresh_session(
        &self,
        config: &AuthConfig,
        tokens: &RequestTokens<'_>,
        refresh_token: &str,
        principal: Option<IpAddr>,
    ) -> Result<Authentication, Refusal> {
        match self.auth_service.refresh_session_for(&config.client, refresh_token, principal).await {
            Ok(refreshed) => Ok(Self::refreshed(refreshed, tokens.access_source, false)),
            Err(err) => Err(Refusal::refresh(err)),
        }
    }

    /// Refreshes a DPoP session whose access token expired. Without the proof for the token
    /// endpoint, the client is told where to sign it (`refresh_htu`) and asked to retry.
    #[allow(clippy::too_many_arguments)]
    async fn refresh_dpop_session(
        &self,
        request: &RequestParts,
        scheme: &str,
        config: &AuthConfig,
        tokens: &RequestTokens<'_>,
        refresh_token: &str,
        expired: ophan_auth::Error,
        principal: Option<IpAddr>,
    ) -> Result<Authentication, Refusal> {
        let Some(access_token) = tokens.access_token.filter(|_| expired.is_expired()) else {
            return Err(Refusal::auth(config, tokens, &expired, None));
        };

        let token_endpoint = match self.auth_service.token_endpoint(&config.client).await {
            Ok(endpoint) => endpoint,
            Err(err) => return Err(Refusal::refresh(err)),
        };

        let Some(refresh_proof) = tokens.dpop_refresh_proof else {
            return Err(Refusal::auth(config, tokens, &expired, Some(&token_endpoint)));
        };

        let refresh = DpopRefresh {
            access_token,
            request: Self::proof_context(request, scheme, tokens),
            refresh_proof,
            refresh_token,
        };

        match self.auth_service.refresh_dpop_session_for(&config.client, refresh, principal).await {
            Ok(refreshed) => Ok(Self::refreshed(refreshed, tokens.access_source, true)),
            Err(err) if err.dpop_nonce().is_some() || err.is_provider_proof_rejection() => {
                Err(Refusal::auth(config, tokens, &err, Some(&token_endpoint)))
            },
            Err(err) if err.status_code() == 401 => Err(Refusal::auth(config, tokens, &err, None)),
            Err(err) => Err(Refusal::refresh(err)),
        }
    }

    fn refreshed(refreshed: ophan_auth::Refreshed<'static, Claims>, access_source: Option<usize>, dpop: bool) -> Authentication {
        let lifetime = |seconds: u64| (seconds > 0).then(|| Duration::from_secs(seconds));

        Authentication {
            claims: refreshed.claims,
            refresh: Some(RefreshedTokens {
                access_token: refreshed.response.access_token.into_owned(),
                refresh_token: refreshed.response.refresh_token.map(|a| a.into_owned()),
                expires_in: lifetime(refreshed.response.expires_in),
                refresh_expires_in: refreshed.response.refresh_expires_in.and_then(lifetime),
                access_source,
                dpop,
            }),
        }
    }

    fn extract_request_tokens<'a>(headers: &'a HeaderMap, uri: &'a Uri, config: &AuthConfig) -> RequestTokens<'a> {
        let (access_source, access_token, scheme) = Self::match_source_scheme(headers, uri, &config.sources);

        let mut refresh_token = None;
        if config.client.oauth_client.as_ref().is_some_and(|c| c.refresh_flow_enabled)
            && let Some(sources) = &config.refresh_sources
        {
            refresh_token = Self::match_source(headers, uri, std::slice::from_ref(sources));
        }

        let dpop_enabled = config.client.dpop_policy != DpopPolicy::Disabled;
        let dpop_proof = match &config.dpop_source {
            Some(source) => Self::match_source(headers, uri, std::slice::from_ref(source)),
            None if dpop_enabled => Self::single_header_value(headers, &DPOP_HEADER),
            None => None,
        };
        let dpop_refresh_proof = dpop_enabled.then(|| Self::single_header_value(headers, &config.dpop_refresh_header)).flatten();

        // A source without a scheme (a cookie, a query parameter, a custom header) carries a
        // DPoP token when the request comes with a proof.
        let access_token_type = scheme.unwrap_or(if dpop_enabled && dpop_proof.is_some() {
            TokenType::DPoP
        } else {
            TokenType::Bearer
        });

        RequestTokens {
            access_token,
            access_source,
            access_token_type,
            refresh_token,
            dpop_proof,
            dpop_refresh_proof,
        }
    }

    fn match_source<'a>(headers: &'a HeaderMap, uri: &'a Uri, sources: &[TokenSource]) -> Option<&'a str> {
        Self::match_source_with_type(headers, uri, sources).0
    }

    /// Match a token source and also detect the token type from the Authorization header scheme.
    /// RFC 6750 §2.1: "Bearer" / RFC 9449 §4.1: "DPoP"
    fn match_source_with_type<'a>(headers: &'a HeaderMap, uri: &'a Uri, sources: &[TokenSource]) -> (Option<&'a str>, TokenType) {
        let (_, token, scheme) = Self::match_source_scheme(headers, uri, sources);
        (token, scheme.unwrap_or(TokenType::Bearer))
    }

    /// Match a token source, with the index of the source and the token type its scheme names:
    /// `None` when the source carries no `Bearer` or `DPoP` scheme.
    fn match_source_scheme<'a>(
        headers: &'a HeaderMap,
        uri: &'a Uri,
        sources: &[TokenSource],
    ) -> (Option<usize>, Option<&'a str>, Option<TokenType>) {
        for (index, source) in sources.iter().enumerate() {
            let (token, token_type) = match source {
                TokenSource::Header { name, prefix } => match headers.get(name).and_then(|v| v.to_str().ok()) {
                    Some(value) => Self::match_header_value(name, value, prefix.as_deref()),
                    None => (None, None),
                },

                TokenSource::QueryParam { name, prefix } => {
                    let tok = uri.query().and_then(|query| {
                        query.split('&').find_map(|pair| {
                            let (k, v) = pair.split_once('=')?;
                            (k == name).then(|| strip_prefix(v, prefix.as_deref())).flatten()
                        })
                    });
                    (tok, None)
                },

                TokenSource::Cookie { name, prefix } => (
                    Self::find_cookie(headers, name).and_then(|v| strip_prefix(v, prefix.as_deref())),
                    None,
                ),
            };

            if let Some(token) = token.filter(|token| !token.is_empty()) {
                return (Some(index), Some(token), token_type);
            }
        }

        (None, None, None)
    }
}

/// Tokens extracted from the incoming request.
pub struct RequestTokens<'a> {
    pub access_token: Option<&'a str>,
    /// Index in [`AuthConfig::sources`] of the source the access token was read from.
    pub access_source: Option<usize>,
    pub access_token_type: TokenType,
    pub refresh_token: Option<&'a str>,
    pub dpop_proof: Option<&'a str>,
    /// Proof for the token endpoint, to refresh an expired DPoP session.
    pub dpop_refresh_proof: Option<&'a str>,
}

/// Why a request was refused, and the `WWW-Authenticate` challenge of a `401`.
struct Refusal {
    error: GatewayError,
    challenge: Option<AuthChallenge>,
}

impl Refusal {
    /// A refused credential. The challenge is `DPoP` when the request presented a DPoP token
    /// or the policy requires one, and names `refresh_htu` when the client may refresh.
    fn auth(config: &AuthConfig, tokens: &RequestTokens, err: &ophan_auth::Error, refresh_htu: Option<&str>) -> Self {
        let error = auth_error_to_gateway(err);
        if err.status_code() != 401 {
            return Self { error, challenge: None };
        }

        let policy = &config.client.dpop_policy;
        let dpop = !policy.is_disabled() && (tokens.access_token_type == TokenType::DPoP || *policy == DpopPolicy::Required);
        let challenge = if dpop {
            AuthChallenge::dpop(err.challenge_error(), refresh_htu, err.dpop_nonce())
        } else {
            AuthChallenge::bearer(err.challenge_error())
        };

        Self { error, challenge: Some(challenge) }
    }

    /// A failed refresh: the provider could not be reached, refused the refresh token, or too
    /// many refreshes are in flight.
    fn refresh(err: ophan_auth::Error) -> Self {
        let error = match err.resolve() {
            ophan_auth::Error::Transport(_) | ophan_auth::Error::ProviderStatus(_) => GatewayError::from(StatusCode::BAD_GATEWAY),
            ophan_auth::Error::Serialization(_) | ophan_auth::Error::InvalidDiscovery(_) => {
                GatewayError::explain(ErrorKind::BadGateway, "invalid response from identity provider")
            },
            ophan_auth::Error::RefreshBusy => {
                GatewayError::explain(ErrorKind::ServiceUnavailable, "token refresh temporarily unavailable")
            },
            ophan_auth::Error::RefreshRejected => auth_error_to_gateway(&err),
            _ => GatewayError::from(StatusCode::UNAUTHORIZED),
        };
        let challenge = (error.kind == ErrorKind::Unauthorized).then(|| AuthChallenge::bearer(err.challenge_error()));

        Self { error, challenge }
    }
}

impl AuthMiddleware {
    #[inline]
    fn is_auth_whitespace(c: char) -> bool {
        c == ' ' || c == '\t'
    }

    /// Splits an `Authorization`-style value into scheme and credentials.
    fn split_auth_scheme(value: &str) -> Option<(&str, &str)> {
        let (scheme, credentials) = value.trim_matches(Self::is_auth_whitespace).split_once(Self::is_auth_whitespace)?;
        let credentials = credentials.trim_matches(Self::is_auth_whitespace);

        (!credentials.is_empty()).then_some((scheme, credentials))
    }

    /// The token type an authentication scheme names; `None` for any other scheme, such as a
    /// custom prefix.
    #[inline]
    fn token_type_for_scheme(scheme: &str) -> Option<TokenType> {
        if scheme.eq_ignore_ascii_case("DPoP") {
            Some(TokenType::DPoP)
        } else if scheme.eq_ignore_ascii_case("Bearer") {
            Some(TokenType::Bearer)
        } else {
            None
        }
    }

    fn match_header_value<'a>(name: &HeaderName, value: &'a str, prefix: Option<&str>) -> (Option<&'a str>, Option<TokenType>) {
        match prefix.map(|p| p.trim_matches(Self::is_auth_whitespace)).filter(|p| !p.is_empty()) {
            Some(expected) => match Self::split_auth_scheme(value) {
                Some((scheme, credentials)) if scheme.eq_ignore_ascii_case(expected) => {
                    (Some(credentials), Self::token_type_for_scheme(expected))
                },
                _ => (None, None),
            },

            None if name == header::AUTHORIZATION => match Self::split_auth_scheme(value) {
                Some((scheme, credentials)) => match Self::token_type_for_scheme(scheme) {
                    Some(token_type) => (Some(credentials), Some(token_type)),
                    None => (None, None),
                },
                None => (Some(value.trim_matches(Self::is_auth_whitespace)), None),
            },

            None => (Some(value.trim_matches(Self::is_auth_whitespace)), None),
        }
    }

    /// Finds cookie `name` across all `Cookie` header fields (HTTP/2 may send
    /// one field per cookie), removing optional surrounding double quotes.
    ///
    /// A browser sends a name twice when two cookies with that name differ in `Domain` or
    /// `Path`, typically one set by the login backend and one by the gateway. The first one is
    /// used, which may be the stale one, so the duplicate is logged.
    fn find_cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
        let mut values = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|pair| {
                let (key, value) = pair.split_once('=')?;
                (key.trim() == name).then(|| Self::unquote(value.trim()))
            });

        let first = values.next()?;
        if values.next().is_some() {
            warn_duplicate_cookie(name);
        }

        Some(first)
    }

    #[inline]
    fn unquote(value: &str) -> &str {
        value.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(value)
    }

    /// Returns the value of `name` when the header is present exactly once.
    fn single_header_value<'a>(headers: &'a HeaderMap, name: &HeaderName) -> Option<&'a str> {
        let mut values = headers.get_all(name).iter();
        let value = values.next()?;
        if values.next().is_some() {
            return None;
        }
        value.to_str().ok()
    }

    /// The authority the client addressed: `:authority` for HTTP/2, else `Host`.
    fn request_authority(request: &RequestParts) -> &str {
        request
            .uri
            .authority()
            .map(|authority| authority.as_str())
            .or_else(|| request.headers.get(header::HOST).and_then(|v| v.to_str().ok()))
            .unwrap_or_default()
    }
}

#[inline]
fn strip_prefix<'a>(value: &'a str, prefix: Option<&str>) -> Option<&'a str> {
    match prefix {
        Some(prefix) => value.strip_prefix(prefix),
        None => Some(value),
    }
}

/// Logs a cookie sent twice, at most once per [`DUPLICATE_COOKIE_WARNING_INTERVAL`]: a client
/// cannot flood the log with it.
fn warn_duplicate_cookie(name: &str) {
    use std::sync::atomic::{AtomicU64, Ordering};

    static LAST: AtomicU64 = AtomicU64::new(0);

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let last = LAST.load(Ordering::Relaxed);

    if now.saturating_sub(last) >= DUPLICATE_COOKIE_WARNING_INTERVAL.as_secs()
        && LAST.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    {
        tracing::warn!(
            cookie = name,
            "auth: the client sent cookie '{name}' more than once, and the first one is used: \
             the cookies differ in Domain or Path; set them with the same attributes as inject"
        );
    }
}

/// Convert an authentication error into a GatewayError with appropriate status code
/// and explanation message. Used to deduplicate error handling in authenticate_request.
#[inline]
fn auth_error_to_gateway(err: &ophan_auth::Error) -> GatewayError {
    let explanation: &'static str = err.log_and_explain();
    GatewayError::explain(StatusCode::from_u16(err.status_code()).unwrap().into(), explanation)
}

fn inject_token(res: &mut ResponseParts, target: &TokenDestination, token: &str, expires_in: Option<Duration>) {
    match target {
        TokenDestination::Header { name, prefix } => {
            if let Some(value) = scheme_header_value(prefix.as_deref(), token) {
                let _ = res.insert_header(name, value);
            }
        },

        TokenDestination::Cookie { name, prefix, path, domain, secure, http_only, same_site } => {
            let mut cookie = Cookie::new(name.as_str(), prefixed(prefix.as_deref(), token));
            cookie.set_path(path);
            if let Some(domain) = domain {
                cookie.set_domain(domain.as_str());
            }
            cookie.set_secure(*secure);
            cookie.set_http_only(*http_only);
            cookie.set_same_site(*same_site);

            if let Some(ttl) = expires_in {
                cookie.set_max_age(ttl);
            }

            if let Ok(value) = cookie.to_header_value() {
                let _ = res.append_header(header::SET_COOKIE, value);
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;
    use ophan_auth::{AuthMode, JwtValidatorConfig, OAuthClientConfig, crypto::HmacAlg};

    fn uri(value: &str) -> Uri {
        value.parse().unwrap()
    }

    fn authorization(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static(value));
        headers
    }

    fn auth_config() -> AuthConfig {
        let client = InnerAuthConfig::new(
            JwtValidatorConfig::new("https://issuer.example.com"),
            AuthMode::new_static(b"secret", HmacAlg::HS256),
        )
        .with_oauth_client(OAuthClientConfig::new("client").enable_refresh_flow());

        AuthConfig {
            client,
            sources: Box::new([TokenSource::bearer()]),
            refresh_sources: Some(TokenSource::refresh()),
            dpop_source: None,
            dpop_refresh_header: DEFAULT_DPOP_REFRESH_HEADER,
            inject_access_token_into: Inject::To(Box::new([TokenDestination::cookie("access")])),
            inject_refresh_token_into: Inject::To(Box::new([TokenDestination::cookie("refresh")])),
            access_mirrors: Box::new([]),
            refresh_mirror: None,
            token_ttl: None,
            refresh_token_ttl: None,
            skip_patterns: None,
        }
    }

    fn claims() -> Claims {
        serde_json::from_value(serde_json::json!({ "sub": "user-1", "exp": 999, "iat": 100 })).unwrap()
    }

    fn set_cookies(response: &ResponseParts) -> Vec<String> {
        response
            .headers
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn extracts_bearer_and_dpop_schemes_without_confusion() {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer bearer-token"));
        let request_uri = uri("/");
        let (token, kind) = AuthMiddleware::match_source_with_type(&headers, &request_uri, &[TokenSource::bearer()]);
        assert_eq!(token, Some("bearer-token"));
        assert_eq!(kind, TokenType::Bearer);

        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("DPoP dpop-token"));
        let (token, kind) = AuthMiddleware::match_source_with_type(
            &headers,
            &request_uri,
            &[TokenSource::Header { name: header::AUTHORIZATION, prefix: None }],
        );
        assert_eq!(token, Some("dpop-token"));
        assert_eq!(kind, TokenType::DPoP);
    }

    #[test]
    fn default_sources_read_both_schemes_and_nothing_else() {
        let request_uri = uri("/");
        let defaults = TokenSource::defaults();

        for (value, expected) in [
            ("Bearer bearer-token", (Some("bearer-token"), TokenType::Bearer)),
            ("bearer  bearer-token", (Some("bearer-token"), TokenType::Bearer)),
            ("DPoP dpop-token", (Some("dpop-token"), TokenType::DPoP)),
            ("dpop dpop-token", (Some("dpop-token"), TokenType::DPoP)),
            ("Basic dXNlcjpwYXNz", (None, TokenType::Bearer)),
            ("raw-token-without-scheme", (None, TokenType::Bearer)),
        ] {
            let headers = authorization(value);
            let detected = AuthMiddleware::match_source_with_type(&headers, &request_uri, &defaults);
            assert_eq!(detected, expected, "value: {value:?}");
        }
    }

    #[test]
    fn configured_bearer_source_rejects_dpop_scheme() {
        let headers = authorization("DPoP dpop-token");
        let request_uri = uri("/");
        let (token, _) = AuthMiddleware::match_source_with_type(&headers, &request_uri, &[TokenSource::bearer()]);
        assert_eq!(token, None);
    }

    #[test]
    fn authorization_scheme_is_case_insensitive_and_whitespace_tolerant() {
        let request_uri = uri("/");
        let any_scheme = [TokenSource::Header { name: header::AUTHORIZATION, prefix: None }];

        for value in ["bearer tok", "BEARER tok", "Bearer    tok", "  Bearer\ttok  "] {
            let headers = authorization(value);
            let bearer = AuthMiddleware::match_source_with_type(&headers, &request_uri, &[TokenSource::bearer()]);
            assert_eq!(bearer, (Some("tok"), TokenType::Bearer), "value: {value:?}");

            let detected = AuthMiddleware::match_source_with_type(&headers, &request_uri, &any_scheme);
            assert_eq!(detected, (Some("tok"), TokenType::Bearer), "value: {value:?}");
        }

        for value in ["dpop tok", "DPOP  tok"] {
            let headers = authorization(value);
            let detected = AuthMiddleware::match_source_with_type(&headers, &request_uri, &any_scheme);
            assert_eq!(detected, (Some("tok"), TokenType::DPoP), "value: {value:?}");
        }

        let dpop_source = [TokenSource::Header { name: header::AUTHORIZATION, prefix: Some("DPoP ".into()) }];
        let headers = authorization("dpop tok");
        let detected = AuthMiddleware::match_source_with_type(&headers, &request_uri, &dpop_source);
        assert_eq!(detected, (Some("tok"), TokenType::DPoP));

        for value in ["Bearer", "Bearer   ", "Basic dXNlcjpwYXNz"] {
            let headers = authorization(value);
            let (token, _) = AuthMiddleware::match_source_with_type(&headers, &request_uri, &[TokenSource::bearer()]);
            assert_eq!(token, None, "value: {value:?}");
        }
    }

    #[test]
    fn extracts_cookie_and_query_tokens() {
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("other=x; session=abc"));
        let cookie_uri = uri("/resource?unused=x");
        let cookie = AuthMiddleware::match_source_with_type(
            &headers,
            &cookie_uri,
            &[TokenSource::Cookie { name: "session".into(), prefix: None }],
        );
        assert_eq!(cookie.0, Some("abc"));

        let empty_headers = HeaderMap::new();
        let query_uri = uri("/resource?unused=x&token=xyz");
        let query = AuthMiddleware::match_source_with_type(
            &empty_headers,
            &query_uri,
            &[TokenSource::QueryParam { name: "token".into(), prefix: None }],
        );
        assert_eq!(query.0, Some("xyz"));
    }

    #[test]
    fn cookie_lookup_spans_multiple_cookie_headers_and_unquotes() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("theme=dark"));
        headers.append(header::COOKIE, HeaderValue::from_static("lang=en"));
        headers.append(header::COOKIE, HeaderValue::from_static("session=\"abc.def\"; other=1"));

        let root = uri("/");
        let source = [TokenSource::Cookie { name: "session".into(), prefix: None }];
        let (token, _) = AuthMiddleware::match_source_with_type(&headers, &root, &source);
        assert_eq!(token, Some("abc.def"));

        let missing = [TokenSource::Cookie { name: "absent".into(), prefix: None }];
        assert_eq!(AuthMiddleware::match_source_with_type(&headers, &root, &missing).0, None);
    }

    #[test]
    fn dpop_proof_defaults_to_dpop_header() {
        let root = uri("/");
        let mut config = auth_config();
        let mut headers = authorization("DPoP access");
        headers.insert(DPOP_HEADER, HeaderValue::from_static("proof"));

        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(tokens.dpop_proof, Some("proof"));

        headers.append(DPOP_HEADER, HeaderValue::from_static("second-proof"));
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(tokens.dpop_proof, None, "multiple DPoP headers must not yield a proof");

        config.client.dpop_policy = DpopPolicy::Disabled;
        headers.insert(DPOP_HEADER, HeaderValue::from_static("proof"));
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(tokens.dpop_proof, None);
    }

    #[test]
    fn a_source_without_a_scheme_carries_a_dpop_token_when_a_proof_comes_with_it() {
        let root = uri("/");
        let mut config = auth_config();
        config.sources = Box::new([TokenSource::Cookie { name: "session".into(), prefix: None }]);

        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, HeaderValue::from_static("session=token"));
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(
            (tokens.access_token, tokens.access_token_type),
            (Some("token"), TokenType::Bearer)
        );

        headers.insert(DPOP_HEADER, HeaderValue::from_static("proof"));
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(
            (tokens.access_token, tokens.access_token_type),
            (Some("token"), TokenType::DPoP)
        );

        config.sources = Box::new([TokenSource::Header {
            name: HeaderName::from_static("x-token"),
            prefix: Some("ApiKey ".into()),
        }]);
        headers.insert("x-token", HeaderValue::from_static("ApiKey token"));
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(
            (tokens.access_token, tokens.access_token_type),
            (Some("token"), TokenType::DPoP)
        );

        config.client.dpop_policy = DpopPolicy::Disabled;
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(tokens.access_token_type, TokenType::Bearer);
    }

    #[test]
    fn an_explicit_bearer_scheme_is_never_upgraded_to_dpop() {
        let mut headers = authorization("Bearer token");
        headers.insert(DPOP_HEADER, HeaderValue::from_static("proof"));
        let (root, config) = (uri("/"), auth_config());
        let tokens = AuthMiddleware::extract_request_tokens(&headers, &root, &config);
        assert_eq!(tokens.access_token_type, TokenType::Bearer);
    }

    #[test]
    fn the_refresh_proof_is_read_from_the_configured_header() {
        let root = uri("/");
        let mut config = auth_config();
        let mut headers = authorization("DPoP token");
        headers.insert(DEFAULT_DPOP_REFRESH_HEADER, HeaderValue::from_static("refresh-proof"));
        assert_eq!(
            AuthMiddleware::extract_request_tokens(&headers, &root, &config).dpop_refresh_proof,
            Some("refresh-proof")
        );

        config.dpop_refresh_header = HeaderName::from_static("x-refresh-proof");
        assert_eq!(
            AuthMiddleware::extract_request_tokens(&headers, &root, &config).dpop_refresh_proof,
            None
        );
        headers.insert("x-refresh-proof", HeaderValue::from_static("custom"));
        assert_eq!(
            AuthMiddleware::extract_request_tokens(&headers, &root, &config).dpop_refresh_proof,
            Some("custom")
        );

        config.client.dpop_policy = DpopPolicy::Disabled;
        assert_eq!(
            AuthMiddleware::extract_request_tokens(&headers, &root, &config).dpop_refresh_proof,
            None
        );
    }

    #[test]
    fn refusals_challenge_with_the_scheme_of_the_request() {
        fn www_authenticate(refusal: &Refusal) -> String {
            let mut response = ResponseParts::build(401, None).unwrap();
            refusal.challenge.as_ref().unwrap().apply(&mut response);
            response.headers.get(header::WWW_AUTHENTICATE).unwrap().to_str().unwrap().to_owned()
        }
        fn refuse(config: &AuthConfig, headers: &HeaderMap, err: &ophan_auth::Error, refresh_htu: Option<&str>) -> Refusal {
            let root = uri("/");
            let tokens = AuthMiddleware::extract_request_tokens(headers, &root, config);
            Refusal::auth(config, &tokens, err, refresh_htu)
        }

        let mut config = auth_config();
        config.sources = TokenSource::defaults();
        let empty = HeaderMap::new();
        let bearer = authorization("Bearer token");
        let dpop = authorization("DPoP token");
        let missing = ophan_auth::Error::MissingToken;
        let refused = ophan_auth::Error::KeyNotFound("kid".into());

        assert_eq!(www_authenticate(&refuse(&config, &empty, &missing, None)), "Bearer");
        assert_eq!(
            www_authenticate(&refuse(&config, &bearer, &refused, None)),
            r#"Bearer error="invalid_token""#
        );

        let challenge = www_authenticate(&refuse(&config, &dpop, &refused, Some("https://idp/token")));
        assert!(challenge.starts_with(r#"DPoP error="invalid_token", algs=""#), "{challenge}");
        assert!(challenge.ends_with(r#"refresh_htu="https://idp/token""#), "{challenge}");

        config.client.dpop_policy = DpopPolicy::Required;
        assert!(www_authenticate(&refuse(&config, &empty, &missing, None)).starts_with("DPoP algs="));

        let forbidden = refuse(&config, &bearer, &ophan_auth::Error::RefreshFlowDisabled, None);
        assert!(forbidden.challenge.is_none(), "only a 401 carries a challenge");
    }

    #[test]
    fn header_source_requires_valid_name() {
        assert!(TokenSource::header("X-Api-Token", None).is_ok());
        assert!(TokenSource::header("bad header", None).is_err());
    }

    #[test]
    fn request_authority_prefers_uri_authority_over_host() {
        let mut request = RequestParts::build("GET", b"/resource", None).unwrap();
        request.insert_header(header::HOST, "api.example.com:8443").unwrap();
        assert_eq!(AuthMiddleware::request_authority(&request), "api.example.com:8443");

        request.set_uri(uri("https://h2.example.com/resource"));
        assert_eq!(AuthMiddleware::request_authority(&request), "h2.example.com");
    }

    #[test]
    fn cookie_injection_sets_security_attributes_and_ttl() {
        let mut response = ResponseParts::build(StatusCode::OK, None).unwrap();
        inject_token(
            &mut response,
            &TokenDestination::cookie("access"),
            "token",
            Some(Duration::from_secs(900)),
        );

        let cookie = response.headers.get(header::SET_COOKIE).unwrap().to_str().unwrap();
        assert!(cookie.contains("access=token"));
        assert!(cookie.contains("Max-Age=900"));
        assert!(cookie.contains("Secure"));
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains("SameSite=Strict"));
    }

    #[test]
    fn refresh_cookie_uses_refresh_lifetime_not_access_lifetime() {
        let middleware_config = auth_config();
        let refreshed = |refresh_expires_in| RefreshedTokens {
            access_token: "new-access".into(),
            refresh_token: Some("new-refresh".into()),
            expires_in: Some(Duration::from_secs(300)),
            refresh_expires_in,
            access_source: Some(0),
            dpop: false,
        };
        let middleware = AuthMiddleware::new();

        let mut response = ResponseParts::build(StatusCode::OK, None).unwrap();
        let context = AuthContext::new(claims(), Some(refreshed(Some(Duration::from_secs(86_400)))));
        middleware.prepare_response(&mut response, &middleware_config, &context);
        let cookies = set_cookies(&response);
        assert!(cookies.iter().any(|c| c.contains("access=new-access") && c.contains("Max-Age=300")));
        assert!(cookies.iter().any(|c| c.contains("refresh=new-refresh") && c.contains("Max-Age=86400")));

        let mut response = ResponseParts::build(StatusCode::OK, None).unwrap();
        let context = AuthContext::new(claims(), Some(refreshed(None)));
        middleware.prepare_response(&mut response, &middleware_config, &context);
        let refresh_cookie = set_cookies(&response).into_iter().find(|c| c.contains("refresh=new-refresh")).unwrap();
        assert!(
            !refresh_cookie.contains("Max-Age"),
            "refresh cookie must be a session cookie: {refresh_cookie}"
        );

        let mut configured = auth_config();
        configured.refresh_token_ttl = Some(Duration::from_secs(7 * 86_400));
        let mut response = ResponseParts::build(StatusCode::OK, None).unwrap();
        middleware.prepare_response(&mut response, &configured, &context);
        assert!(
            set_cookies(&response)
                .iter()
                .any(|c| c.contains("refresh=new-refresh") && c.contains("Max-Age=604800"))
        );
    }

    fn refreshed_tokens(access_source: Option<usize>, dpop: bool) -> RefreshedTokens {
        RefreshedTokens {
            access_token: "new-access".into(),
            refresh_token: Some("new-refresh".into()),
            expires_in: None,
            refresh_expires_in: None,
            access_source,
            dpop,
        }
    }

    fn mirroring(sources: Box<[TokenSource]>, refresh: TokenSource) -> AuthConfig {
        let mut config = AuthConfig {
            sources,
            refresh_sources: Some(refresh),
            inject_access_token_into: Inject::Mirror,
            inject_refresh_token_into: Inject::Mirror,
            ..auth_config()
        };
        config.prepare().unwrap();
        config
    }

    fn response_with(config: &AuthConfig, refreshed: RefreshedTokens) -> ResponseParts {
        let mut response = ResponseParts::build(StatusCode::OK, None).unwrap();
        AuthMiddleware::new().prepare_response(&mut response, config, &AuthContext::new(claims(), Some(refreshed)));
        response
    }

    #[test]
    fn refreshed_tokens_go_back_the_way_they_came() {
        let cookies = mirroring(
            Box::new([TokenSource::Cookie { name: "op_token".into(), prefix: None }]),
            TokenSource::Cookie { name: "op_refresh".into(), prefix: None },
        );
        let set = set_cookies(&response_with(&cookies, refreshed_tokens(Some(0), false)));
        assert!(
            set.iter()
                .any(|c| c.starts_with("op_token=new-access") && c.contains("HttpOnly") && !c.contains("Domain"))
        );
        assert!(set.iter().any(|c| c.starts_with("op_refresh=new-refresh")));

        let headers = mirroring(TokenSource::defaults(), TokenSource::header("X-Refresh-Token", None).unwrap());
        let response = response_with(&headers, refreshed_tokens(Some(1), true));
        assert_eq!(response.headers.get(ACCESS_TOKEN_HEADER).unwrap(), "new-access");
        assert_eq!(response.headers.get("x-refresh-token").unwrap(), "new-refresh");
        assert!(response.headers.get(header::AUTHORIZATION).is_none());
        assert!(set_cookies(&response).is_empty());

        let prefixed = mirroring(
            Box::new([TokenSource::header("X-Api-Token", Some("Token ")).unwrap()]),
            TokenSource::refresh(),
        );
        let response = response_with(&prefixed, refreshed_tokens(None, false));
        assert_eq!(response.headers.get("x-api-token").unwrap(), "Token new-access");
    }

    #[test]
    fn a_header_scheme_is_written_with_one_space() {
        for scheme in ["Token", "Token ", "  Token\t"] {
            let config = mirroring(
                Box::new([TokenSource::header("X-Api-Token", Some(scheme)).unwrap()]),
                TokenSource::refresh(),
            );
            let response = response_with(&config, refreshed_tokens(Some(0), false));
            assert_eq!(response.headers.get("x-api-token").unwrap(), "Token new-access", "{scheme:?}");

            let mut request = upstream_request(&[("x-api-token", "Token expired")]);
            config.forward_refreshed(&mut request, &refreshed_tokens(Some(0), false)).unwrap();
            assert_eq!(request.headers.get("x-api-token").unwrap(), "Token new-access", "{scheme:?}");
        }
    }

    #[test]
    fn inject_takes_the_prefix_of_the_source_with_its_name() {
        let mut config = AuthConfig {
            sources: Box::new([TokenSource::Cookie { name: "op".into(), prefix: Some("tk_".into()) }]),
            inject_access_token_into: Inject::To(Box::new([TokenDestination::cookie("op"), TokenDestination::cookie("other")])),
            ..auth_config()
        };
        config.prepare().unwrap();

        let set = set_cookies(&response_with(&config, refreshed_tokens(Some(0), false)));
        assert!(set.iter().any(|c| c.starts_with("op=tk_new-access;")), "{set:?}");
        assert!(set.iter().any(|c| c.starts_with("other=new-access;")), "{set:?}");

        let mut request = upstream_request(&[("cookie", "op=tk_expired; theme=dark")]);
        config.forward_refreshed(&mut request, &refreshed_tokens(Some(0), false)).unwrap();
        assert_eq!(request.headers.get(header::COOKIE).unwrap(), "theme=dark; op=tk_new-access");
    }

    #[test]
    fn mixed_sources_mirror_the_one_the_request_used() {
        let config = mirroring(
            Box::new([TokenSource::Cookie { name: "op_token".into(), prefix: None }, TokenSource::bearer()]),
            TokenSource::refresh(),
        );

        let response = response_with(&config, refreshed_tokens(Some(1), false));
        assert_eq!(response.headers.get(ACCESS_TOKEN_HEADER).unwrap(), "new-access");
        assert!(!set_cookies(&response).iter().any(|c| c.starts_with("op_token=")));
    }

    #[test]
    fn inject_cookie_carries_its_domain() {
        let mut response = ResponseParts::build(StatusCode::OK, None).unwrap();
        let mut shared = TokenDestination::cookie("op");
        if let TokenDestination::Cookie { domain, .. } = &mut shared {
            *domain = Some("example.com".into());
        }
        inject_token(&mut response, &shared, "token", None);

        assert!(set_cookies(&response)[0].contains("Domain=example.com"));
    }

    fn upstream_request(headers: &[(&'static str, &'static str)]) -> RequestParts {
        let mut request = RequestParts::build("GET", b"/orders", None).unwrap();
        for (name, value) in headers {
            request.append_header(*name, *value).unwrap();
        }
        request
    }

    #[test]
    fn upstream_gets_the_refreshed_bearer_token() {
        let config = mirroring(TokenSource::defaults(), TokenSource::refresh());
        let mut request = upstream_request(&[("authorization", "Bearer expired"), ("cookie", "refresh_token=old")]);
        config.forward_refreshed(&mut request, &refreshed_tokens(Some(0), false)).unwrap();
        assert_eq!(request.headers.get(header::AUTHORIZATION).unwrap(), "Bearer new-access");

        let config = mirroring(
            Box::new([TokenSource::Cookie { name: "op_token".into(), prefix: None }]),
            TokenSource::refresh(),
        );
        let mut request = upstream_request(&[("cookie", "theme=dark; op_token=expired"), ("cookie", "refresh_token=old")]);
        config.forward_refreshed(&mut request, &refreshed_tokens(Some(0), false)).unwrap();
        assert_eq!(
            request.headers.get(header::COOKIE).unwrap(),
            "theme=dark; refresh_token=old; op_token=new-access"
        );
        assert_eq!(request.headers.get_all(header::COOKIE).iter().count(), 1);
    }

    #[test]
    fn upstream_gets_no_dpop_pair_after_a_dpop_refresh() {
        let config = mirroring(TokenSource::defaults(), TokenSource::refresh());
        let mut request = upstream_request(&[("authorization", "DPoP expired"), ("dpop", "proof"), ("accept", "*/*")]);
        config.forward_refreshed(&mut request, &refreshed_tokens(Some(1), true)).unwrap();

        assert!(request.headers.get(header::AUTHORIZATION).is_none());
        assert!(request.headers.get("dpop").is_none());
        assert_eq!(request.headers.get(header::ACCEPT).unwrap(), "*/*");
    }

    #[test]
    fn a_duplicated_cookie_reads_the_first_value() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, HeaderValue::from_static("op_refresh=rotated; theme=dark"));
        headers.append(header::COOKIE, HeaderValue::from_static("op_refresh=stale"));

        assert_eq!(AuthMiddleware::find_cookie(&headers, "op_refresh"), Some("rotated"));
        assert_eq!(AuthMiddleware::find_cookie(&headers, "theme"), Some("dark"));
        assert_eq!(AuthMiddleware::find_cookie(&headers, "missing"), None);
    }

    #[test]
    fn claims_header_is_encoded_once() {
        let context = AuthContext::new(claims(), None);
        let first = context.claims_header().expect("claims must encode");
        let second = context.claims_header().unwrap();

        assert!(std::ptr::eq(first, second));
        assert_eq!(first.as_bytes(), context.claims.encode_bytes().unwrap().as_slice());
    }

    #[test]
    fn custom_prefix_is_stripped() {
        assert_eq!(strip_prefix("Token abc", Some("Token ")), Some("abc"));
        assert_eq!(strip_prefix("Bearer abc", Some("Token ")), None);
        assert_eq!(strip_prefix("abc", None), Some("abc"));
    }
}
