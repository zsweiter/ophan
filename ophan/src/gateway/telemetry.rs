//! What the gateway records about each request: metrics, the access log, and the trace it
//! propagates and exports with a span per upstream attempt.

use std::time::SystemTime;

use http::StatusCode;
use ophan_net::proxy::Session;
use pingora::prelude::*;

use crate::balancer::{Backend, BackendAddr};
use crate::config::TracePropagation;
use crate::gateway::ctx::{OphanCtx, Tracing, UpstreamSpan};
use crate::logging::access::{AccessEntry, AccessLog};
use crate::metrics::GatewayMetrics;
use crate::observability::otlp::{AttributeValue, OtlpExporter, SpanKind, SpanRecord};
use crate::observability::trace::{self, TraceContext};

pub struct Telemetry {
    gateway: Box<str>,
    propagation: TracePropagation,
    metrics: GatewayMetrics,
}

impl Telemetry {
    pub fn new(gateway: &str, propagation: TracePropagation) -> Self {
        Self {
            gateway: gateway.into(),
            propagation,
            metrics: GatewayMetrics::new(gateway),
        }
    }

    /// Takes the trace of the client, or starts one, and decides whether ophan's span is
    /// exported and propagated. Without an exporter a client trace is forwarded untouched.
    /// Nothing is traced while propagation is off.
    pub fn start(&self, session: &Session, ctx: &mut OphanCtx) {
        if !self.propagation.is_enabled() {
            return;
        }

        let exporter = OtlpExporter::get();
        let incoming = TraceContext::extract(&session.req_header().headers, self.propagation);

        let (trace, inject) = match incoming {
            Some(trace) => (trace, exporter.is_some()),
            None => (TraceContext::root(exporter.is_none_or(OtlpExporter::sample_root)), true),
        };
        let span_start = (exporter.is_some() && trace.sampled).then(|| SystemTime::now() - ctx.started_at.elapsed());

        ctx.tracing = Some(Box::new(Tracing { trace, inject, span_start, upstream_span: None }));
    }

    /// Opens the span of an attempt to reach the upstream, when the request span is exported.
    pub fn upstream_attempt(&self, tracing: &mut Option<Box<Tracing>>) {
        if let Some(tracing) = tracing.as_mut()
            && tracing.span_start.is_some()
        {
            tracing.upstream_span = Some(UpstreamSpan { trace: tracing.trace.child(), start: SystemTime::now() });
        }
    }

    /// Closes the span of an attempt to `backend` that is retried on another backend.
    pub fn upstream_retry(&self, session: &Session, ctx: &mut OphanCtx, backend: &Backend, connect_failed: bool) {
        let span = ctx.tracing.as_mut().and_then(|t| t.upstream_span.take());
        if let (Some(span), Some(exporter)) = (span, OtlpExporter::get()) {
            let reason = if connect_failed {
                "connection failed, retried"
            } else {
                "reused connection closed, retried"
            };
            self.export_upstream_span(exporter, session, span, backend, None, Some(reason.to_string()));
        }
    }

    /// Writes the trace headers of the attempt, or of the request, into the upstream request.
    pub fn propagate(&self, ctx: &OphanCtx, upstream_request: &mut RequestHeader) -> Result<()> {
        let Some(tracing) = ctx.tracing.as_deref().filter(|t| t.inject) else {
            return Ok(());
        };

        let trace = tracing.upstream_span.as_ref().map_or(&tracing.trace, |span| &span.trace);
        if self.propagation.w3c {
            upstream_request.insert_header(trace::TRACEPARENT, trace.traceparent())?;
        }
        if self.propagation.b3 {
            for name in trace::B3_MULTI {
                upstream_request.remove_header(name);
            }
            upstream_request.insert_header(trace::B3, trace.b3())?;
        }
        Ok(())
    }

    /// Counts a request a policy refused.
    pub fn rejected(&self, ctx: &OphanCtx, status: StatusCode) {
        let counter = if ctx.policies.limiter.as_ref().is_some_and(|l| l.limited) {
            &self.metrics.rejected_rate_limit
        } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
            &self.metrics.rejected_auth
        } else {
            &self.metrics.rejected_other
        };

        counter.inc();
    }

    /// Records a finished request: its metrics, its access log line and its spans.
    pub fn finish(&self, session: &Session, error: Option<&Error>, ctx: &mut OphanCtx) {
        let status = session.response_written().map(|r| r.status);
        let code = status.map_or(0, |s| s.as_u16());
        let elapsed = ctx.started_at.elapsed();
        let route = ctx.matched_route.as_deref().map(|r| &r.metrics);

        self.metrics.observe(route, &session.req_header().method, status, elapsed);

        if let Some(access_log) = AccessLog::get() {
            self.write_access_log(access_log, session, error, ctx, code, elapsed);
        }

        let Some(start) = ctx.tracing.as_ref().and_then(|t| t.span_start) else {
            return;
        };
        let Some(exporter) = OtlpExporter::get() else {
            return;
        };

        let span = ctx.tracing.as_mut().and_then(|t| t.upstream_span.take());
        if let (Some(span), Some(backend)) = (span, ctx.selected_backend.as_deref()) {
            let failure = match (error, ctx.upstream_status) {
                (Some(e), _) if *e.esource() == ErrorSource::Upstream => Some(e.to_string()),
                (_, Some(status)) if status >= 400 => Some(format!("HTTP {status}")),
                _ => None,
            };
            self.export_upstream_span(exporter, session, span, backend, ctx.upstream_status, failure);
        }
        self.export_span(exporter, session, error, ctx, code, start);
    }

    fn write_access_log(
        &self,
        access_log: &AccessLog,
        session: &Session,
        error: Option<&Error>,
        ctx: &OphanCtx,
        status: u16,
        elapsed: std::time::Duration,
    ) {
        let request = session.req_header();

        access_log.write(&AccessEntry {
            request_id: std::str::from_utf8(ctx.request_id.as_bytes()).unwrap_or("-"),
            client_request_id: ctx.client_request_id.as_ref().and_then(|id| std::str::from_utf8(id.as_bytes()).ok()),
            trace_id: ctx.tracing.as_ref().map(|t| t.trace.trace_id),
            gateway: &self.gateway,
            client: ctx.client_known.then_some(ctx.client_addr),
            method: request.method.as_str(),
            path: request.uri.path(),
            route: ctx.matched_route.as_ref().map(|r| &*r.path),
            upstream: ctx.upstream().map(|upstream| &*upstream.name),
            backend: ctx.selected_backend.as_ref().map(|b| &b.addr as &dyn std::fmt::Display),
            status,
            bytes_sent: session.body_bytes_sent(),
            duration: elapsed,
            error: error
                .map(|e| e as &dyn std::fmt::Display)
                .or_else(|| ctx.rejection.as_ref().map(|r| &r.reason as &dyn std::fmt::Display)),
        });
    }

    fn export_span(
        &self,
        exporter: &OtlpExporter,
        session: &Session,
        error: Option<&Error>,
        ctx: &OphanCtx,
        status: u16,
        start: SystemTime,
    ) {
        let Some(trace) = ctx.tracing.as_ref().map(|t| t.trace) else {
            return;
        };

        let request = session.req_header();
        let route = ctx.matched_route.as_ref().map(|r| &*r.path);
        let name = match route {
            Some(route) => format!("{} {route}", request.method),
            None => request.method.to_string(),
        };

        let mut attributes = vec![
            ("http.request.method", AttributeValue::Str(request.method.to_string())),
            ("url.path", AttributeValue::Str(request.uri.path().to_string())),
            ("url.scheme", AttributeValue::Str(ctx.scheme.as_str().to_string())),
            ("ophan.gateway", AttributeValue::Str(self.gateway.to_string())),
            (
                "ophan.request_id",
                AttributeValue::Str(String::from_utf8_lossy(ctx.request_id.as_bytes()).into_owned()),
            ),
        ];
        if ctx.client_known {
            attributes.push(("client.address", AttributeValue::Str(ctx.client_addr.to_string())));
        }
        if status != 0 {
            attributes.push(("http.response.status_code", AttributeValue::Int(i64::from(status))));
        }
        if let Some(route) = route {
            attributes.push(("http.route", AttributeValue::Str(route.to_string())));
        }
        if let Some(upstream) = ctx.upstream().map(|upstream| &*upstream.name) {
            attributes.push(("ophan.upstream", AttributeValue::Str(upstream.to_string())));
        }
        if let Some(backend) = ctx.selected_backend.as_ref() {
            attributes.push(("ophan.backend", AttributeValue::Str(backend.addr.to_string())));
        }

        let error = match error {
            Some(e) => Some(e.to_string()),
            None if status >= 500 => Some(format!("HTTP {status}")),
            None => None,
        };

        exporter.record(SpanRecord {
            trace,
            kind: SpanKind::Server,
            name,
            start,
            end: SystemTime::now(),
            attributes,
            error,
        });
    }

    fn export_upstream_span(
        &self,
        exporter: &OtlpExporter,
        session: &Session,
        span: UpstreamSpan,
        backend: &Backend,
        status: Option<u16>,
        error: Option<String>,
    ) {
        let method = &session.req_header().method;
        let mut attributes = vec![("http.request.method", AttributeValue::Str(method.to_string()))];

        match &backend.addr {
            BackendAddr::Tcp(addr) => {
                attributes.push(("server.address", AttributeValue::Str(addr.ip().to_string())));
                attributes.push(("server.port", AttributeValue::Int(i64::from(addr.port()))));
            },
            BackendAddr::Host(host) => {
                let (name, port) = host.into_parts();
                attributes.push(("server.address", AttributeValue::Str(name.to_string())));
                attributes.push(("server.port", AttributeValue::Int(i64::from(port))));
            },
            #[cfg(unix)]
            BackendAddr::Uds(path) => {
                attributes.push(("network.transport", AttributeValue::Str("unix".to_string())));
                attributes.push(("network.peer.address", AttributeValue::Str(path.display().to_string())));
            },
        }

        if let Some(status) = status {
            attributes.push(("http.response.status_code", AttributeValue::Int(i64::from(status))));
        }

        exporter.record(SpanRecord {
            trace: span.trace,
            kind: SpanKind::Client,
            name: method.to_string(),
            start: span.start,
            end: SystemTime::now(),
            attributes,
            error,
        });
    }
}
