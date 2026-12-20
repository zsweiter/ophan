use arc_swap::ArcSwap;
use bytes::Bytes;
use http::{HeaderValue, StatusCode};
use ophan_net::http::header;
use ophan_net::proxy::Session;
use ophan_sec::ClientAddress;
use pingora::prelude::*;
use pingora::upstreams::peer::ALPN;
use std::sync::Arc;
use std::time::Duration;

use crate::balancer::BalancerError;
use crate::config::{BackendTarget, GatewayConfig, RequestProtocol, TracePropagation};
use crate::gateway::ctx::OphanCtx;
use crate::gateway::error::{self, GatewayError};
use crate::gateway::forwarding::Forwarding;
use crate::gateway::request_line::{self, Target};
use crate::gateway::responder::Responder;
use crate::gateway::telemetry::Telemetry;
use crate::lifecycle;
use crate::logging::RequestId;
use crate::middlewares::auth::AuthMiddleware;
use crate::middlewares::cors::CorsMiddleware;
use crate::middlewares::limiter::RateLimitMiddleware;
use crate::middlewares::waf::WafEngineMiddleware;
use crate::middlewares::{FilterAction, Pipeline};
use crate::routing::params::ParamSpans;
use crate::state::AppContext;

use ophan_static::StaticService;

/// Constants to control request flow in proxy hooks.
pub struct RequestFlow;

impl RequestFlow {
    /// Signal that the request should be terminated (response already sent).
    pub const TERMINATE: bool = true;
    /// Signal that the proxy should continue to the next lifecycle phase.
    pub const CONTINUE: bool = false;
}

/// Downstream keep-alive when the listener does not configure one.
const DEFAULT_KEEPALIVE_SECS: u64 = 60;

/// Read and write timeout of an upgraded WebSocket tunnel when the route sets no `timeouts.tunnel`.
const DEFAULT_TUNNEL_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

pub struct OphanGateway {
    pub app_context: Arc<ArcSwap<AppContext>>,
    pub pipeline: Pipeline,
    pub static_service: StaticService,
    pub telemetry: Telemetry,
}

#[async_trait::async_trait]
impl pingora::proxy::ProxyHttp for OphanGateway {
    type CTX = OphanCtx;

    fn new_ctx(&self) -> Self::CTX {
        OphanCtx::new()
    }

    fn persist_connection_context(&self, _session: &Session, _ctx: &Self::CTX) -> Option<Box<dyn std::any::Any + Send + Sync>> {
        Some(Box::new(super::app::ReusedConnection))
    }

    /// Phase 0a – Early request filtering (before route resolution).
    ///
    /// Everything that depends on the connection, once per request: takes the context
    /// snapshot, finds the listener, applies its access rules, resolves the client address
    /// and scheme, applies keep-alive, idle timeout and request size, and normalizes the path.
    ///
    /// A refused request is stored in `ctx.rejection` and answered by `request_filter`, since an
    /// error returned here is logged by pingora as a server error.
    async fn early_request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        super::app::head_received();
        let app = self.app_context.load_full();
        let listener = app.listeners.lookup(session.as_downstream().server_addr());

        let tls = session.digest().is_some_and(|d| d.ssl_digest.is_some());
        let peer = session.as_downstream().client_addr().and_then(|a| a.as_inet()).map(|a| a.ip().to_canonical());
        if let Some(peer) = peer {
            ctx.client_addr = peer;
            ctx.client_known = true;
        }

        // Access rules apply to plaintext TCP here: TLS connections were checked before the
        // handshake and Unix sockets have no peer address.
        if !tls
            && let Some(peer) = peer
            && !listener.admits(peer)
        {
            return Responder::refuse(
                session,
                ctx,
                StatusCode::FORBIDDEN,
                "connection rejected by listener access rules",
            );
        }

        let headers = &session.req_header().headers;

        ctx.client_addr = match listener.client_address(peer, headers) {
            ClientAddress::Resolved(ip) => ip,
            ClientAddress::MissingHeader => {
                return Responder::refuse(
                    session,
                    ctx,
                    StatusCode::BAD_REQUEST,
                    "missing or invalid client address header",
                );
            },
            ClientAddress::Rejected => {
                return Responder::refuse(
                    session,
                    ctx,
                    StatusCode::FORBIDDEN,
                    "request rejected by listener trusted proxies",
                );
            },
        };
        
        ctx.client_known = true;
        ctx.scheme = listener.client_scheme(tls, peer, headers);
        ctx.peer_trusted = listener.trusts(peer, headers);
        ctx.peer = peer;
        ctx.protocol = RequestProtocol::from(session.req_header());

        if lifecycle::is_draining() {
            session.set_keepalive(None);
        } else {
            let keepalive = listener.keepalive.map_or(DEFAULT_KEEPALIVE_SECS, |d| d.as_secs());
            session.set_keepalive(Some(keepalive));
        }

        if let Some(idle) = listener.idle {
            session.as_downstream_mut().set_read_timeout(Some(idle));
            session.as_downstream_mut().set_write_timeout(Some(idle));
        }

        if request_line::head_size(session.req_header()) > listener.max_header_size {
            return Responder::refuse(
                session,
                ctx,
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "request head exceeds the listener limit",
            );
        }

        let target = {
            let header = session.req_header();
            match request_line::request_host(header) {
                None => Err("missing request host"),
                Some(_) => match Target::classify(&header.method, header.raw_path()) {
                    Target::Origin => Ok(None),
                    Target::Absolute => Ok(Some(header.uri.clone())),
                    Target::Invalid => Err("invalid request target"),
                },
            }
        };

        match target {
            Ok(Some(origin)) => session.req_header_mut().set_uri(origin),
            Ok(None) => {},
            Err(reason) => return Responder::refuse(session, ctx, StatusCode::BAD_REQUEST, reason),
        }

        if let Some(limit) = listener.max_request_size {
            let declared = session
                .get_header(header::CONTENT_LENGTH)
                .and_then(|v| std::str::from_utf8(v.as_bytes().trim_ascii()).ok())
                .and_then(|v| v.parse::<u64>().ok());

            if declared.is_some_and(|len| len > limit) {
                return Responder::refuse(
                    session,
                    ctx,
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "request body exceeds the listener limit",
                );
            }
        }

        let header = session.req_header();
        if let Some(path) = ophan_net::http::utils::normalize_path(header.uri.path()) {
            let mut path_and_query = path;
            if let Some(query) = header.uri.query() {
                path_and_query.push('?');
                path_and_query.push_str(query);
            }

            let mut parts = header.uri.clone().into_parts();
            let Ok(path_and_query) = http::uri::PathAndQuery::try_from(path_and_query) else {
                return Responder::refuse(session, ctx, StatusCode::BAD_REQUEST, "invalid request path");
            };
            parts.path_and_query = Some(path_and_query);

            let Ok(uri) = http::Uri::from_parts(parts) else {
                return Responder::refuse(session, ctx, StatusCode::BAD_REQUEST, "invalid request URI");
            };
            session.req_header_mut().set_uri(uri);
        }

        ctx.max_request_size = listener.max_request_size;
        ctx.app = Some(app);

        Ok(())
    }

    /// Phase 0 – Entry point for every incoming request.
    ///
    /// 1. Resolves the `[HttpRoute]` via the router (host + method + path).
    /// 2. Stores `matched_route` in ctx once the middleware pipeline ran.
    /// 3. Runs the middleware pipeline (`pre_request`):
    ///    - On `Respond` → writes the response directly (e.g. CORS preflight).
    ///    - On `Reject`  → writes an error response via `reject`.
    ///    - On `Continue` → proceeds.
    /// 4. If the resolved backend is **static** → serves the file immediately.
    /// 5. If the resolved backend is **upstream** → returns `Ok(false)` to continue
    ///    to phase 1 (`upstream_peer`).
    ///
    /// # Invariants
    /// - After this hook, `ctx.matched_route` is always `Some`.
    /// - `ctx.client_addr` is updated from the actual downstream socket.
    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let client_request_id = session.get_header(&header::X_REQUEST_ID).and_then(RequestId::from_client);
        ctx.request_id = match client_request_id {
            Some(id) if ctx.peer_trusted => id,
            other => {
                ctx.client_request_id = other;
                RequestId::new_uuid()
            },
        };

        self.telemetry.start(session, ctx);

        if let Some(rejection) = ctx.rejection {
            return Box::pin(self.responder().reject(session, ctx, GatewayError::from(rejection.status))).await;
        }

        let Some(app) = ctx.app.as_ref() else {
            return Err(Error::new_str("no application context"));
        };

        let request = session.as_downstream().req_header();
        let host = ophan_net::http::utils::client_host(request, false);

        let path = request.uri.path();
        let route = match app.router.match_route(host, &request.method, path) {
            Ok(matched) => {
                if matched.value.uses_params {
                    ctx.params = ParamSpans::capture(path, matched.params.iter().map(|(_, value)| value));
                }
                Arc::clone(matched.value)
            },
            Err(err) => {
                let error = GatewayError::from(err.status_code());
                return Box::pin(self.responder().reject(session, ctx, error)).await;
            },
        };

        if let Some(error) = route.protocols.check(ctx.protocol) {
            return Box::pin(self.responder().reject(session, ctx, error)).await;
        }

        if let Some(error) = request_line::cross_origin_upgrade(request, ctx.protocol, ctx.scheme, route.cors_policy.as_deref()) {
            return Box::pin(self.responder().reject(session, ctx, error)).await;
        }

        if let Some(headers) = route.headers.as_ref() {
            headers.apply_request_ingress(session.req_header_mut());
        }

        let request = session.as_downstream().req_header();
        let mut scope = ctx.policy_scope();
        let action = self.pipeline.on_request(request, &route, &mut scope).await;
        ctx.matched_route = Some(route);
        let route = ctx.route()?;

        match action {
            FilterAction::Continue => { /* continue */ },
            FilterAction::Reject(status) => {
                self.telemetry.rejected(ctx, status);
                return Box::pin(self.responder().reject(session, ctx, GatewayError::from(status))).await;
            },
            FilterAction::EarlyResponse(status) => {
                return Box::pin(self.responder().status(session, ctx, status)).await;
            },
        }

        match &route.backend {
            BackendTarget::Upstream(_) => {},

            BackendTarget::Static(static_cfg) => {
                Box::pin(self.responder().static_file(session, ctx, static_cfg)).await?;
                return Ok(RequestFlow::TERMINATE);
            },
        }

        Ok(RequestFlow::CONTINUE)
    }

    /// Phase 1 – Process request body chunks (upstream flows only).
    ///
    /// Enforces the listener body size limit and runs the body policies.
    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()>
    where
        Self::CTX: Send + Sync,
    {
        if let Some(chunk) = body.as_ref() {
            ctx.request_body_bytes += chunk.len() as u64;

            if ctx.max_request_size.is_some_and(|limit| ctx.request_body_bytes > limit) {
                return Err(Error::explain(HTTPStatus(413), "request body exceeds the listener limit"));
            }
        }

        if ctx.policies.waf.is_none() {
            return Ok(());
        }

        // The route is cloned out of `ctx`, which the policies borrow mutably (only reached
        // when a WAF policy is configured for this route).
        let route = Arc::clone(ctx.route()?);
        let request = session.as_downstream().req_header();

        match self.pipeline.on_request_body(request, &route, body, end_of_stream, &mut ctx.policy_scope()).await {
            FilterAction::Continue => Ok(()),
            FilterAction::Reject(status) | FilterAction::EarlyResponse(status) => {
                Err(Error::explain(HTTPStatus(status.as_u16()), "request body rejected by policy"))
            },
        }
    }

    /// Phase 2 – Select upstream backend (only for upstream routes).
    ///
    /// Picks a backend with the configured balance strategy and returns its peer with
    /// the route timeouts applied. On a retry the previous backend is released, and charged
    /// with the failure only when it could not be reached.
    async fn upstream_peer(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<Box<HttpPeer>> {
        let connect_failed = std::mem::take(&mut ctx.connect_failed);
        if let Some(previous) = ctx.selected_backend.take() {
            previous.release();
            if connect_failed {
                previous.record_failure();
                ctx.report_outcome(&previous, false);
            }

            self.telemetry.upstream_retry(session, ctx, &previous, connect_failed);
        }

        let (Some(route), Some(app)) = (ctx.matched_route.as_deref(), ctx.app.as_deref()) else {
            return Err(Error::new_str("no upstream candidate"));
        };
        let BackendTarget::Upstream(upstream) = &route.backend else {
            return Err(Error::new_str("no upstream candidate"));
        };

        let backend = app.load_balancer.select_backend(upstream.id.0, ctx.client_addr).map_err(|e| match e {
            // !If this error triggers, the configuration has a bug that bypassed the empty upstream validation.
            BalancerError::UpstreamEmpty => Error::explain(error::UPSTREAM_EMPTY, e.format(&upstream.name)),
            // !If this error triggers, the configuration has a bug that bypassed the upstream reference validation.
            BalancerError::UpstreamNotFound => Error::explain(error::UPSTREAM_NOT_FOUND, e.format(&upstream.name)),
            BalancerError::AllServersUnhealthy | BalancerError::NoServersDiscovered => {
                Error::explain(ErrorType::HTTPStatus(503), e.format(&upstream.name))
            },
            BalancerError::AtCapacity => Error::explain(error::AT_CAPACITY, e.format(&upstream.name)),
        })?;

        self.telemetry.upstream_attempt(&mut ctx.tracing);

        let backend = &**ctx.selected_backend.insert(backend);
        let mut peer = backend.peer().await?;

        if let Some(ref timeouts) = route.timeouts
            && let Some(timeout) = timeouts.connect
        {
            peer.options.connection_timeout = Some(timeout);
            peer.options.total_connection_timeout = peer.options.total_connection_timeout.map(|total| total.max(timeout));
        }

        ctx.tunnel_timeout = None;

        if ctx.protocol == RequestProtocol::WebSocket {
            let tunnel = route.timeouts.as_ref().and_then(|t| t.tunnel).unwrap_or(DEFAULT_TUNNEL_TIMEOUT);
            peer.options.alpn = ALPN::H1;
            peer.options.read_timeout = Some(tunnel);
            peer.options.write_timeout = Some(tunnel);
            ctx.tunnel_timeout = Some(tunnel);
            return Ok(Box::new(peer));
        }

        if let Some(ref streaming) = route.streaming
            && !streaming.buffering
        {
            peer.options.read_timeout = Some(Duration::from_secs(300));
            peer.options.write_timeout = Some(Duration::from_secs(300));
        }

        if let Some(ref timeouts) = route.timeouts {
            if let Some(timeout) = timeouts.read {
                peer.options.read_timeout = Some(timeout);
            }
            if let Some(timeout) = timeouts.send {
                peer.options.write_timeout = Some(timeout);
            }
        }

        Ok(Box::new(peer))
    }

    /// A failed connect is retried on another backend when the request can be replayed.
    fn fail_to_connect(&self, session: &mut Session, _peer: &HttpPeer, ctx: &mut Self::CTX, mut e: Box<Error>) -> Box<Error> {
        ctx.connect_failed = true;
        if session.req_header().method.is_idempotent() {
            e.set_retry(true);
        }

        e
    }

    /// Errors caused by the client, such as a connection closed before the response or a 4xx
    /// status, and requests shed at `max_requests` are not logged as server errors: the access
    /// log records them with their reason.
    fn suppress_error_log(&self, _session: &Session, _ctx: &Self::CTX, error: &Error) -> bool {
        error::is_client_error(error) || *error.etype() == error::AT_CAPACITY
    }

    /// Phase 3 – Modify upstream request before sending.
    ///
    /// Mutates the upstream `RequestHeader`:
    /// - Rewrites the `Host` header to the actual backend address.
    /// - Sets the forwarding headers and the request id.
    /// - Injects `x-user-claims` with encoded JWT claims (if authenticated).
    /// - Applies the route header mutations and URI rewrite rules.
    ///
    /// # Invariants
    /// - `ctx.matched_route` **must** be `Some`.
    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let route = ctx.route()?;

        self.pipeline.on_upstream_request(upstream_request, route, &ctx.policies).await?;

        let downstream = session.req_header();
        let host_header = downstream.headers.get(header::HOST);
        let authority = match downstream.uri.authority() {
            Some(authority) if host_header.is_none_or(|host| host.as_bytes() != authority.as_str().as_bytes()) => {
                HeaderValue::from_str(authority.as_str()).ok()
            },
            _ => None,
        };

        Forwarding {
            peer: ctx.peer,
            peer_trusted: ctx.peer_trusted,
            client: ctx.client_addr,
            scheme: ctx.scheme,
            host: authority.as_ref().or(host_header),
        }
        .apply(upstream_request)?;

        if let Some(host) = ctx.selected_backend.as_ref().and_then(|b| b.host_header.as_ref()) {
            upstream_request.insert_header(header::HOST, host.clone())?;
        }

        upstream_request.insert_header(header::wire::X_REQUEST_ID, ctx.request_id.as_header_value().clone())?;

        self.telemetry.propagate(ctx, upstream_request)?;

        let path = session.req_header().uri.path();

        if let Some(headers) = route.headers.as_ref() {
            headers.apply_request_upstream(upstream_request, path, &ctx.params)?;
        }

        // Rewrite uri when have rewrite rules for this route
        if let Some(rewrite) = route.rewrite.as_ref()
            && let Some(uri) = rewrite
                .rewrite_uri(&upstream_request.uri, path, &ctx.params)
                .map_err(|e| Error::because(ErrorType::InternalError, "rewritten URI is invalid", e))?
        {
            upstream_request.set_uri(uri);
        }

        Ok(())
    }

    /// Phase 5 – Applies the route `response_origin` header rules to the upstream response.
    async fn upstream_response_filter(
        &self,
        _session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        ctx.upstream_status = Some(upstream_response.status.as_u16());

        if let Some(headers) = ctx.matched_route.as_ref().and_then(|r| r.headers.as_ref()) {
            headers.apply_response_origin(upstream_response)?;
        }

        Ok(())
    }

    /// Phase 6 – Modify downstream response after upstream responds.
    ///
    /// Runs the pipeline's `pre_response` (CORS response headers) and
    /// injects accumulated middleware policy headers (`CorsContext`,
    /// `RateLimitContext`, etc.) into the downstream response.
    ///
    /// # Invariants
    /// - `ctx.matched_route` **must** be `Some`.
    async fn response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if upstream_response.status == StatusCode::SWITCHING_PROTOCOLS
            && let Some(tunnel) = ctx.tunnel_timeout
        {
            let downstream = session.as_downstream_mut();
            downstream.set_read_timeout(Some(tunnel));
            downstream.set_write_timeout(Some(tunnel));
        }

        let route = ctx.route()?;

        self.pipeline.prepare_response(upstream_response, Some(route), &ctx.policies, ctx.vary);
        Responder::finish(upstream_response, ctx);

        Ok(())
    }

    /// Error handler – called when the proxy cannot reach the upstream.
    ///
    /// Maps internal pingora errors to appropriate HTTP status codes and
    /// writes an error response via `handle_error`. Policy context headers
    /// are included in the error response.
    ///
    /// The status comes from [`error::failure_status`].
    ///
    /// Nothing is written when the response has already started.
    async fn fail_to_proxy(&self, session: &mut Session, e: &Error, ctx: &mut Self::CTX) -> pingora::proxy::FailToProxy
    where
        Self::CTX: Send + Sync,
    {
        let (code, error) = error::failure_status(e);

        let response_started = session.response_written().is_some();

        let can_reuse = code > 0 && !response_started && session.as_downstream_mut().is_body_done();
        if !can_reuse {
            session.set_keepalive(None);
        }

        if code > 0 && !response_started {
            self.responder().error(session, ctx, error).await.unwrap_or_else(|err| {
                tracing::error!("failed to send error response to downstream: {err}");
            });
        }

        pingora::proxy::FailToProxy { error_code: code, can_reuse_downstream: can_reuse }
    }

    /// Phase 7 – Final cleanup after response is fully sent or request fails.
    ///
    /// Releases the selected backend, charges upstream errors to it for health
    /// accounting and records the request metrics.
    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        if let Some(ref backend) = ctx.selected_backend {
            backend.release();

            let upstream_error = error.is_some_and(|e| *e.esource() == ErrorSource::Upstream);
            if upstream_error {
                backend.record_failure();
            }

            if let Some(config) = ctx.upstream().and_then(|upstream| upstream.circuit_breaker.as_ref()) {
                let ok = match upstream_error {
                    true => Some(false),
                    false => ctx.upstream_status.map(|status| !config.is_failure_status(status)),
                };
                if let Some(ok) = ok {
                    ctx.report_outcome(backend, ok);
                }
            }
        };

        self.telemetry.finish(session, error, ctx);
    }
}

impl OphanGateway {
    pub fn new(app_context: Arc<ArcSwap<AppContext>>, config: &GatewayConfig, propagation: TracePropagation) -> Self {
        Self {
            app_context,
            pipeline: Pipeline::new(
                AuthMiddleware::new(),
                RateLimitMiddleware::new(),
                WafEngineMiddleware::new(),
                CorsMiddleware::new(),
            ),
            static_service: StaticService::new(2048, Duration::from_secs(15)),
            telemetry: Telemetry::new(&config.name, propagation),
        }
    }

    /// Writes the responses of the gateway itself.
    pub fn responder(&self) -> Responder<'_> {
        Responder::new(&self.pipeline, &self.static_service)
    }
}
