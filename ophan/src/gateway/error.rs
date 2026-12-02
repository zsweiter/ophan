use std::{borrow::Cow, error::Error as StdError};

use bytes::{Bytes, BytesMut};
use http::{HeaderValue, StatusCode};
use ophan_net::http::header;
use std::fmt::Write as _;

pub type BoxError = Box<dyn StdError + Send + Sync>;

#[derive(Debug)]
pub struct GatewayError {
    pub kind: ErrorKind,
    pub message: Option<Cow<'static, str>>,
    pub source: Option<BoxError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    BadRequest,
    Unauthorized,
    Forbidden,
    NotFound,
    MethodNotAllowed,
    Conflict,
    TooManyRequests,
    PayloadTooLarge,
    UnsupportedMediaType,
    RangeNotSatisfiable,
    MisdirectedRequest,

    BadGateway,
    ServiceUnavailable,
    GatewayTimeout,

    InternalServerError,

    /// Any other error status, with its canonical reason as message.
    Other(StatusCode),
}

impl From<ErrorKind> for StatusCode {
    fn from(value: ErrorKind) -> Self {
        match value {
            ErrorKind::BadRequest => StatusCode::BAD_REQUEST,
            ErrorKind::Unauthorized => StatusCode::UNAUTHORIZED,
            ErrorKind::Forbidden => StatusCode::FORBIDDEN,
            ErrorKind::NotFound => StatusCode::NOT_FOUND,
            ErrorKind::MethodNotAllowed => StatusCode::METHOD_NOT_ALLOWED,
            ErrorKind::Conflict => StatusCode::CONFLICT,
            ErrorKind::TooManyRequests => StatusCode::TOO_MANY_REQUESTS,
            ErrorKind::PayloadTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            ErrorKind::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ErrorKind::RangeNotSatisfiable => StatusCode::RANGE_NOT_SATISFIABLE,
            ErrorKind::MisdirectedRequest => StatusCode::MISDIRECTED_REQUEST,

            ErrorKind::BadGateway => StatusCode::BAD_GATEWAY,
            ErrorKind::ServiceUnavailable => StatusCode::SERVICE_UNAVAILABLE,
            ErrorKind::GatewayTimeout => StatusCode::GATEWAY_TIMEOUT,

            ErrorKind::InternalServerError => StatusCode::INTERNAL_SERVER_ERROR,
            ErrorKind::Other(status) => status,
        }
    }
}

impl From<StatusCode> for ErrorKind {
    fn from(value: StatusCode) -> Self {
        match value {
            StatusCode::BAD_REQUEST => ErrorKind::BadRequest,
            StatusCode::UNAUTHORIZED => ErrorKind::Unauthorized,
            StatusCode::FORBIDDEN => ErrorKind::Forbidden,
            StatusCode::NOT_FOUND => ErrorKind::NotFound,
            StatusCode::METHOD_NOT_ALLOWED => ErrorKind::MethodNotAllowed,
            StatusCode::CONFLICT => ErrorKind::Conflict,
            StatusCode::TOO_MANY_REQUESTS => ErrorKind::TooManyRequests,
            StatusCode::PAYLOAD_TOO_LARGE => ErrorKind::PayloadTooLarge,
            StatusCode::UNSUPPORTED_MEDIA_TYPE => ErrorKind::UnsupportedMediaType,
            StatusCode::RANGE_NOT_SATISFIABLE => ErrorKind::RangeNotSatisfiable,
            StatusCode::MISDIRECTED_REQUEST => ErrorKind::MisdirectedRequest,

            StatusCode::BAD_GATEWAY => ErrorKind::BadGateway,
            StatusCode::SERVICE_UNAVAILABLE => ErrorKind::ServiceUnavailable,
            StatusCode::GATEWAY_TIMEOUT => ErrorKind::GatewayTimeout,

            StatusCode::INTERNAL_SERVER_ERROR => ErrorKind::InternalServerError,
            status if status.is_client_error() || status.is_server_error() => ErrorKind::Other(status),
            _ => ErrorKind::InternalServerError,
        }
    }
}

impl ErrorKind {
    pub fn default_message(&self) -> &'static str {
        match self {
            Self::BadRequest => "Bad request",
            Self::Unauthorized => "Authentication required",
            Self::Forbidden => "Access denied",
            Self::NotFound => "The requested resource was not found",
            Self::MethodNotAllowed => "HTTP method not allowed",
            Self::Conflict => "Conflict",
            Self::TooManyRequests => "Rate limit exceeded",
            Self::PayloadTooLarge => "Payload too large",
            Self::UnsupportedMediaType => "Unsupported media type",
            Self::RangeNotSatisfiable => "Requested range not satisfiable",
            Self::MisdirectedRequest => "No site is configured for this host",
            Self::BadGateway => "Bad gateway",
            Self::ServiceUnavailable => "Service unavailable",
            Self::GatewayTimeout => "Upstream server timeout",
            Self::InternalServerError => "Internal server error",
            Self::Other(status) => match status.canonical_reason() {
                Some(reason) => reason,
                None => "Error",
            },
        }
    }
}

impl GatewayError {
    #[inline]
    pub fn new(kind: ErrorKind) -> Self {
        Self { kind, message: None, source: None }
    }

    pub fn message(&self) -> Cow<'static, str> {
        self.message.clone().unwrap_or_else(|| Cow::Borrowed(self.kind.default_message()))
    }

    pub fn explain(kind: ErrorKind, message: impl Into<String>) -> Self {
        Self {
            kind,
            message: Some(Cow::Owned(message.into())),
            source: None,
        }
    }
}

impl From<StatusCode> for GatewayError {
    fn from(value: StatusCode) -> Self {
        GatewayError::new(value.into())
    }
}

/// Every server of the upstream has `max_requests` in flight: the request is shed with a 503,
/// recorded in the access log but not logged as a server error.
pub const AT_CAPACITY: pingora::ErrorType = pingora::ErrorType::Custom("UpstreamAtCapacity");
/// The route names an upstream that is not registered: a configuration bug.
pub const UPSTREAM_NOT_FOUND: pingora::ErrorType = pingora::ErrorType::Custom("UpstreamNotFound");
/// The upstream has no servers configured: a configuration bug.
pub const UPSTREAM_EMPTY: pingora::ErrorType = pingora::ErrorType::Custom("UpstreamEmpty");

/// Whether `error` comes from the client side rather than ophan or an upstream.
pub fn is_client_error(error: &pingora::Error) -> bool {
    use pingora::{ErrorSource, ErrorType::HTTPStatus};

    *error.esource() == ErrorSource::Downstream || matches!(error.etype(), HTTPStatus(code) if *code < 500)
}

/// Status answered for an error that ended the proxying, `0` when nothing can be sent:
/// - `HTTPStatus` codes are propagated as-is, and a request shed at capacity is a `503`;
/// - a missing or empty upstream is a configuration bug: `500`;
/// - upstream timeouts are `504`, any other upstream error `502`;
/// - a downstream read timeout is `408`, a closed connection gets nothing, any other
///   downstream error `400`.
pub fn failure_status(e: &pingora::Error) -> (u16, GatewayError) {
    use pingora::ErrorSource;
    use pingora::ErrorType::*;

    match e.etype() {
        HTTPStatus(code) => (
            *code,
            GatewayError::from(StatusCode::from_u16(*code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)),
        ),
        etype if *etype == AT_CAPACITY => (503, GatewayError::from(StatusCode::SERVICE_UNAVAILABLE)),
        etype @ Custom(name) if *etype == UPSTREAM_NOT_FOUND || *etype == UPSTREAM_EMPTY => {
            (500, GatewayError::explain(ErrorKind::InternalServerError, *name))
        },
        _ => match e.esource() {
            ErrorSource::Upstream => match e.etype() {
                ConnectTimedout | ReadTimedout | WriteTimedout => (504, GatewayError::new(ErrorKind::GatewayTimeout)),
                _ => (502, GatewayError::new(ErrorKind::BadGateway)),
            },
            ErrorSource::Downstream => match e.etype() {
                WriteError | ReadError | ConnectionClosed => (0, GatewayError::new(ErrorKind::BadRequest)),
                ReadTimedout => (408, GatewayError::from(StatusCode::REQUEST_TIMEOUT)),
                _ => (400, GatewayError::new(ErrorKind::BadRequest)),
            },
            ErrorSource::Internal | ErrorSource::Unset => (500, GatewayError::new(ErrorKind::InternalServerError)),
        },
    }
}

#[cold]
pub fn build_error_body(error: &GatewayError, accept: Option<&[u8]>, request_id: &str) -> (StatusCode, Bytes, HeaderValue) {
    let status: StatusCode = error.kind.into();

    let error_name = status.canonical_reason().unwrap_or("Unknown error");
    let error_message = error.message();

    let wants_json = accept.is_some_and(|accept| memchr::memmem::find(accept, b"application/json").is_some());

    // Worst case: JSON/HTML escaping can expand each character up to 6x, so the
    // buffers are sized for the fully escaped text and never reallocate.
    let dynamic_metadata_len = 4 + error_message.len() * 6 + error_name.len() * 6 + request_id.len() + 16;
    let (content_type, body) = match wants_json {
        true => {
            let mut buf = BytesMut::with_capacity(60 + dynamic_metadata_len + 16);

            write!(
                buf,
                r#"{{"status_code":{},"message":"{}","error":"{}","request_id":"{}"}}"#,
                status.as_u16(),
                json_escape(&error_message),
                json_escape(error_name),
                json_escape(request_id)
            )
            .unwrap();

            (header::CONTENT_TYPE_JSON.clone(), Bytes::from(buf))
        },
        false => {
            let error_name = html_escape(error_name);
            let error_message = html_escape(&error_message);
            let request_id = html_escape(request_id);

            let mut buf = BytesMut::with_capacity(2400 + dynamic_metadata_len);
            write!(
                buf,
                r#"<!doctype html>
<html lang="en">
    <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>{status_code} {error_name}</title>
        <style>
            * {{
                box-sizing: border-box;
            }}

            :root {{
                color-scheme: light dark;
                --bg: #f8fafc;
                --surface: #ffffff;
                --text: #1e293b;
                --text-muted: #475569;
                --border: #e2e8f0;
                --link: #2563eb;
                --pattern: rgba(148, 163, 184, 0.08);
            }}

            @media (prefers-color-scheme: dark) {{
                :root {{
                    --bg: #1c1e23;
                    --surface: #111827;
                    --text: #f8fafc;
                    --text-muted: #cbd5e1;
                    --border: #334155;
                    --link: #60a5fa;
                    --pattern: rgba(51, 65, 85, 0.18);
                }}
            }}

            html {{
                height: 100%;
                width: 100%;
                background: var(--bg);
                background-image: linear-gradient(324deg, transparent 0%, transparent 45%, var(--pattern) 45%, var(--pattern) 47%, transparent 47%, transparent 100%), linear-gradient(208deg, transparent 0%, transparent 40%, var(--pattern) 40%, var(--pattern) 80%, transparent 80%, transparent 100%), linear-gradient(202deg, transparent 0%, transparent 20%, var(--pattern) 20%, var(--pattern) 40%, transparent 40%, transparent 100%), linear-gradient(338deg, transparent 0%, transparent 10%, var(--pattern) 10%, var(--pattern) 72%, transparent 72%, transparent 100%);
            }}

            body {{
                font-family: Inter, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
                color: var(--text);
                display: flex;
                align-items: center;
                justify-content: center;
                min-height: 100vh;
                margin: 0;
                line-height: 1.6;
            }}

            .card {{
                background: var(--surface);
                padding: 32px;
                border-radius: 12px;
                width: 480px;
                border: 1px solid var(--border);
            }}

            h1 {{
                margin: 0;
                font-size: 32px;
                color: var(--text);
            }}

            p {{
                color: var(--text-muted);
                font-size: 1.05rem;
            }}

            code {{
                color: var(--link);
            }}
        </style>
    </head>
    <body>
        <div class="card">
            <h1>{status_code} {error_name}</h1>
            <p>{error_message}</p>
            <p>Request ID: <code>{request_id}</code></p>
        </div>
    </body>
</html>"#,
                status_code = status.as_u16(),
                error_name = error_name,
                error_message = error_message,
                request_id = request_id
            )
            .unwrap();

            (header::CONTENT_TYPE_HTML.clone(), Bytes::from(buf))
        },
    };

    (status, body, content_type)
}

fn html_escape(s: &str) -> Cow<'_, str> {
    if !s.as_bytes().iter().any(|&b| matches!(b, b'<' | b'>' | b'&' | b'"' | b'\'')) {
        return Cow::Borrowed(s);
    }

    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

fn json_escape(s: &str) -> Cow<'_, str> {
    if !s.as_bytes().iter().any(|&b| matches!(b, b'"' | b'\\' | b'\n' | b'\r' | b'\t')) {
        return Cow::Borrowed(s);
    }

    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[allow(dead_code)]
pub mod gateway {
    pub const MISSING_ROUTE_CONTEXT: &str = "GW-0001";
    pub const MISSING_BACKEND_CONTEXT: &str = "GW-0002";
    pub const INVALID_REQUEST_STATE: &str = "GW-0003";
    pub const DOUBLE_RESPONSE: &str = "GW-0004";
}

#[allow(dead_code)]
pub mod proxy {
    pub const UPSTREAM_NOT_SELECTED: &str = "PX-0001";
    pub const UPSTREAM_CONNECTION_FAILED: &str = "PX-0002";
    pub const INVALID_REWRITE: &str = "PX-0003";
    pub const INVALID_UPSTREAM_RESPONSE: &str = "PX-0004";
}

#[allow(dead_code)]
pub mod auth {
    pub const MISSING_JWT_CONTEXT: &str = "AU-0001";
    pub const INVALID_AUTH_STATE: &str = "AU-0002";
    pub const JWKS_REFRESH_FAILED: &str = "AU-0003";
}

#[allow(dead_code)]
pub mod cors {
    pub const INVALID_POLICY: &str = "CO-0001";
    pub const INVALID_PREFLIGHT: &str = "CO-0002";
}

#[allow(dead_code)]
pub mod limiter {
    pub const COUNTER_OVERFLOW: &str = "RL-0001";
    pub const STORAGE_FAILURE: &str = "RL-0002";
}

#[allow(dead_code)]
pub mod waf {
    pub const ENGINE_FAILURE: &str = "WF-0001";
    pub const RULESET_CORRUPTED: &str = "WF-0002";
}

#[allow(dead_code)]
pub mod config {
    pub const ROUTER_INCONSISTENT: &str = "CF-0001";
    pub const UPSTREAM_NOT_FOUND: &str = "CF-0002";
    pub const EMPTY_UPSTREAM: &str = "CF-0003";
}

pub fn description(code: &str) -> &'static str {
    match code {
        "GW-0001" => "Matched route missing from request context.",
        "GW-0002" => "Selected backend missing from request context.",
        "GW-0003" => "Gateway request lifecycle invariant violated.",
        "GW-0004" => "Response generated more than once.",
        _ => "Unknown internal error.",
    }
}

#[macro_export]
macro_rules! bug {
    ($code:expr) => {{
        tracing::error!(
            code = $code,
            file = file!(),
            line = line!(),
            module = module_path!(),
            "BUG: {}",
            $crate::gateway::error::description($code)
        );

        ::pingora::Error::explain(
            ::pingora::ErrorType::InternalError,
            format!(
                "BUG[{}] {}",
                $code,
                $crate::gateway::error::description($code)
            ),
        )
    }};

    ($code:expr, $($arg:tt)+) => {{
        tracing::error!(
            code = $code,
            file = file!(),
            line = line!(),
            module = module_path!(),
            "BUG: {}",
            format!($($arg)+)
        );

        ::pingora::Error::explain(
            ::pingora::ErrorType::InternalError,
            format!(
                "BUG[{}] {} ({})",
                $code,
                $crate::gateway::error::description($code),
                format!($($arg)+)
            ),
        )
    }};
}

#[cfg(test)]
mod failure_tests {
    use super::*;
    use pingora::{Error, ErrorType};

    #[test]
    fn client_errors_are_not_server_errors() {
        let closed = Error::explain(ErrorType::ConnectionClosed, "client went away").into_down();
        assert!(is_client_error(&closed));
        assert!(is_client_error(&Error::explain(ErrorType::HTTPStatus(413), "too large")));

        assert!(!is_client_error(&Error::explain(ErrorType::HTTPStatus(503), "unavailable")));
        assert!(!is_client_error(
            &Error::explain(ErrorType::ConnectRefused, "upstream down").into_up()
        ));
        assert!(!is_client_error(&Error::new_str("internal")));
    }

    #[test]
    fn failure_statuses() {
        let status = |e: Box<Error>| failure_status(&e).0;
        assert_eq!(status(Error::explain(ErrorType::HTTPStatus(503), "x")), 503);
        assert_eq!(status(Error::explain(AT_CAPACITY, "x")), 503);
        assert_eq!(status(Error::explain(UPSTREAM_EMPTY, "x")), 500);
        assert_eq!(status(Error::explain(UPSTREAM_NOT_FOUND, "x")), 500);
        assert_eq!(status(Error::explain(ErrorType::ConnectTimedout, "x").into_up()), 504);
        assert_eq!(status(Error::explain(ErrorType::ConnectRefused, "x").into_up()), 502);
        assert_eq!(status(Error::explain(ErrorType::ReadTimedout, "x").into_down()), 408);
        assert_eq!(status(Error::explain(ErrorType::ConnectionClosed, "x").into_down()), 0);
        assert_eq!(status(Error::new_str("internal")), 500);
    }
}
