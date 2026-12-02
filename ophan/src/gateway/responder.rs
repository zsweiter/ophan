//! Responses the gateway writes itself: errors, rejections, early answers and static files.

use http::{HeaderValue, StatusCode};
use ophan_net::http::header;
use ophan_net::proxy::{HttpBody, HttpResponse, ResponseParts, Session, SessionExt};
use ophan_static::StaticService;
use pingora::prelude::*;

use crate::config::StaticUpstream;
use crate::gateway::ctx::{OphanCtx, Rejection};
use crate::gateway::error::{GatewayError, build_error_body};
use crate::gateway::proxy::RequestFlow;
use crate::middlewares::Pipeline;

/// Writes the responses of the gateway, with the response headers of the policies that ran,
/// the request id and the route `response_egress` rules, as a proxied response gets them.
pub struct Responder<'a> {
    pipeline: &'a Pipeline,
    static_files: &'a StaticService,
}

impl<'a> Responder<'a> {
    pub fn new(pipeline: &'a Pipeline, static_files: &'a StaticService) -> Self {
        Self { pipeline, static_files }
    }

    /// Request id and route `response_egress` header rules, applied to every response sent.
    pub fn finish(response: &mut ResponseParts, ctx: &OphanCtx) {
        let _ = response.insert_header(header::wire::X_REQUEST_ID, ctx.request_id.as_header_value().clone());

        if let Some(headers) = ctx.matched_route.as_ref().and_then(|r| r.headers.as_ref()) {
            headers.apply_response_egress(response);
        }
    }

    /// Records a refusal of `early_request_filter`, answered by `request_filter`. The
    /// connection is closed after the response, so an unread request body is never drained.
    pub fn refuse(session: &mut Session, ctx: &mut OphanCtx, status: StatusCode, reason: &'static str) -> Result<()> {
        session.set_keepalive(None);
        ctx.rejection = Some(Rejection { status, reason });
        Ok(())
    }

    /// The error page of `error`, in the format the client accepts. Nothing is written once a
    /// response has started.
    pub async fn error(&self, session: &mut Session, ctx: &OphanCtx, error: GatewayError) -> Result<()> {
        if session.response_written().is_some() {
            return Ok(());
        }

        let accept = session.get_header(header::ACCEPT).map(|a| a.as_bytes());
        let (status, body, content_type) = build_error_body(&error, accept, &ctx.request_id);

        let mut response = HttpResponse::with_capacity(status, 4)
            .with_header(header::CONTENT_TYPE, content_type)
            .with_header(header::CONTENT_LENGTH, HeaderValue::from(body.len()))
            .with_body(HttpBody::Bytes(body));

        if status == StatusCode::TOO_MANY_REQUESTS
            && let Some(limiter) = ctx.policies.limiter.as_ref()
        {
            response = response.with_header(header::RETRY_AFTER, HeaderValue::from(limiter.reset_at.0.max(1)));
        }

        if status == StatusCode::METHOD_NOT_ALLOWED
            && let Some(app) = ctx.app.as_ref()
        {
            let request = session.req_header();
            let host = ophan_net::http::utils::client_host(request, false);
            if let Some(allow) = app.router.allowed_methods(host, request.uri.path())
                && let Ok(value) = HeaderValue::from_str(&allow)
            {
                response = response.with_header(header::ALLOW, value);
            }
        }

        self.write(session, ctx, response).await
    }

    /// Answers with the error page of `error` and ends the request.
    pub async fn reject(&self, session: &mut Session, ctx: &OphanCtx, error: GatewayError) -> Result<bool> {
        self.error(session, ctx, error).await?;
        Ok(RequestFlow::TERMINATE)
    }

    /// Answers with an empty response of `status` and ends the request.
    pub async fn status(&self, session: &mut Session, ctx: &OphanCtx, status: StatusCode) -> Result<bool> {
        let mut response = HttpResponse::with_capacity(status, 2);

        if status != StatusCode::NO_CONTENT && status != StatusCode::NOT_MODIFIED {
            response = response.with_header(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        }

        self.write(session, ctx, response).await?;
        Ok(RequestFlow::TERMINATE)
    }

    /// Serves the file the request names from a static backend.
    pub async fn static_file(&self, session: &mut Session, ctx: &OphanCtx, upstream: &StaticUpstream) -> Result<()> {
        match upstream {
            StaticUpstream::Local(serve_config) => match self.static_files.serve(serve_config, session.req_header()).await {
                Ok(response) => self.write(session, ctx, response).await,
                Err(error) => self.error(session, ctx, GatewayError::from(error.status)).await,
            },
        }
    }

    async fn write(&self, session: &mut Session, ctx: &OphanCtx, response: HttpResponse) -> Result<()> {
        let (mut header, body) = response.into_parts();
        let route = ctx.matched_route.as_deref();

        self.pipeline.prepare_response(&mut header, route, &ctx.policies, ctx.vary);
        Self::finish(&mut header, ctx);

        session.write_response(header, body).await
    }
}
