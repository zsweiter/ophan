//! The state of one request, carried through every phase of the proxy.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use http::StatusCode;
use ophan_net::http::Scheme;
use ophan_net::http::vary::VarySet;
use pingora::prelude::*;

use crate::balancer::Backend;
use crate::config::{RequestProtocol, UpstreamConfig};
use crate::gateway::error;

use crate::logging::RequestId;
use crate::middlewares::{PolicyContext, PolicyScope};
use crate::observability::trace::TraceContext;
use crate::routing::params::ParamSpans;
use crate::state::{AppContext, HttpRoute};

/// Per-request context passed through all proxy lifecycle hooks.
pub struct OphanCtx {
    /// Context snapshot taken when the request arrived. Every phase uses it, so a
    /// concurrent hot reload never mixes routes and upstreams from two configs.
    pub app: Option<Arc<AppContext>>,
    pub matched_route: Option<Arc<HttpRoute>>,
    /// Values of the route parameters in the request path, kept only for routes that use them.
    pub params: ParamSpans,
    pub selected_backend: Option<Arc<Backend>>,
    /// Original client address (see `trusted_proxies`).
    pub client_addr: IpAddr,
    /// Whether `client_addr` was resolved, from the socket or a trusted proxy header.
    pub client_known: bool,
    /// Socket address of the peer; `None` on Unix socket listeners.
    pub peer: Option<IpAddr>,
    /// Whether the peer is a trusted proxy whose forwarding headers are kept.
    pub peer_trusted: bool,

    pub policies: PolicyContext,
    pub vary: VarySet,

    pub request_body_bytes: u64,
    pub max_request_size: Option<u64>,
    /// Scheme the client used: TLS on our listener, or `X-Forwarded-Proto` from a trusted proxy.
    pub scheme: Scheme,

    /// Protocol a client request is made with, as a route sees it.
    pub protocol: RequestProtocol,

    // Logging and tracing
    pub request_id: RequestId,
    /// `X-Request-Id` an untrusted client sent, kept for the access log only: requests from
    /// peers outside `trusted_proxies` get an id of ophan's.
    pub client_request_id: Option<RequestId>,
    pub started_at: Instant,
    /// Trace of the request, only while trace propagation is on.
    pub tracing: Option<Box<Tracing>>,
    pub upstream_status: Option<u16>,
    /// The last attempt could not connect to its backend. A retry after a pooled connection
    /// the backend had closed leaves it unset: that backend is not at fault.
    pub connect_failed: bool,
    /// Rejection decided by `early_request_filter`, answered by `request_filter`.
    pub rejection: Option<Rejection>,
    /// Read and write timeout of the client side once a WebSocket upgrade is accepted; set
    /// only for upgrade requests.
    pub tunnel_timeout: Option<Duration>,
}

/// A request refused before routing: the status sent and the reason written to the access log.
#[derive(Debug, Clone, Copy)]
pub struct Rejection {
    pub status: StatusCode,
    pub reason: &'static str,
}

/// Trace of a request: the context it propagates and the spans ophan exports for it.
pub struct Tracing {
    pub trace: TraceContext,
    /// Whether the upstream request carries ophan's trace headers instead of the client's.
    pub inject: bool,
    /// Wall clock start of a span that is exported.
    pub span_start: Option<SystemTime>,
    /// Exported span of the current attempt to reach the upstream.
    pub upstream_span: Option<UpstreamSpan>,
}

/// `CLIENT` span of one attempt to reach the upstream, child of ophan's `SERVER` span.
pub struct UpstreamSpan {
    pub trace: TraceContext,
    pub start: SystemTime,
}

impl Default for OphanCtx {
    fn default() -> Self {
        Self::new()
    }
}

impl OphanCtx {
    /// The part of the context the policies read and record.
    pub fn policy_scope(&mut self) -> PolicyScope<'_> {
        PolicyScope {
            client_addr: self.client_addr,
            scheme: self.scheme,
            policies: &mut self.policies,
            vary: &mut self.vary,
        }
    }

    pub fn new() -> Self {
        Self {
            app: None,
            matched_route: None,
            selected_backend: None,
            client_addr: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            client_known: false,
            peer: None,
            peer_trusted: false,
            policies: PolicyContext::default(),
            vary: VarySet::default(),
            request_body_bytes: 0,
            max_request_size: None,
            scheme: Scheme::Http,
            protocol: RequestProtocol::default(),

            request_id: RequestId::empty(),
            client_request_id: None,
            started_at: Instant::now(),
            tracing: None,
            connect_failed: false,
            upstream_status: None,
            params: ParamSpans::default(),
            rejection: None,
            tunnel_timeout: None,
        }
    }

    /// The upstream the request was routed to; `None` before routing and for static files.
    #[inline]
    pub fn upstream(&self) -> Option<&UpstreamConfig> {
        self.matched_route.as_deref()?.backend.upstream()
    }

    /// Records whether a request to `backend` succeeded, for the circuit breaker of its upstream.
    pub fn report_outcome(&self, backend: &Backend, ok: bool) {
        if let (Some(app), Some(upstream)) = (self.app.as_ref(), self.upstream())
            && upstream.circuit_breaker.is_some()
        {
            app.load_balancer.report_outcome(upstream.id.0, backend, ok);
        }
    }

    /// `ctx.matched_route` **must** be `Some`. If missing, it is a bug (the route
    ///   was resolved in `request_filter` and should never be cleared).
    #[inline]
    pub fn route(&self) -> Result<&Arc<HttpRoute>> {
        use crate::bug;

        self.matched_route.as_ref().ok_or_else(|| bug!(error::gateway::MISSING_ROUTE_CONTEXT))
    }
}
