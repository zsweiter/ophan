//! Checks on the request head: the form of the request target, the presence of a host and the
//! size of the head before a request is routed, and the protocol a route accepts after.

use http::{Method, StatusCode};
use ophan_net::http::header;
use ophan_net::http::utils::strip_port;
use pingora::http::RequestHeader;

use crate::config::{RequestProtocol, RouteProtocols};
use crate::gateway::error::{ErrorKind, GatewayError};

/// Form of a request target (RFC 9112 §3.2).
#[derive(Debug, PartialEq, Eq)]
pub enum Target {
    /// `/path?query`, or `*` on `OPTIONS`.
    Origin,
    /// `http://authority/path`. Pingora already rejects a `Host` that differs from the
    /// authority, so only the path is kept.
    Absolute,
    /// Anything else, which pingora would route as `/` but forward verbatim.
    Invalid,
}

impl Target {
    /// Form of the target `raw` of a request with `method`.
    pub fn classify(method: &Method, raw: &[u8]) -> Self {
        match raw.first() {
            Some(b'/') => return Self::Origin,
            _ if raw == b"*" && method == Method::OPTIONS => return Self::Origin,
            _ => {},
        }

        let Ok(raw) = std::str::from_utf8(raw) else {
            return Self::Invalid;
        };

        let rest = ["http://", "https://"].iter().find_map(|scheme| {
            raw.get(..scheme.len())
                .filter(|prefix| prefix.eq_ignore_ascii_case(scheme))
                .map(|_| &raw[scheme.len()..])
        });

        let Some(rest) = rest else {
            return Self::Invalid;
        };

        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let authority = &rest[..end];

        if authority.is_empty() || authority.contains('@') {
            return Self::Invalid;
        }

        Self::Absolute
    }
}

/// The host a request is addressed to: `:authority` on HTTP/2, the `Host` header on HTTP/1.
/// `None` when it is missing, empty or not valid text.
pub fn request_host(header: &RequestHeader) -> Option<&str> {
    let host = match header.uri.authority() {
        Some(authority) => authority.as_str(),
        None => header.headers.get(http::header::HOST)?.to_str().ok()?,
    };

    let host = host.trim();
    (!strip_port(host).is_empty()).then_some(host)
}

/// Size of the request head as received: request line and header lines.
pub fn head_size(header: &RequestHeader) -> u64 {
    let line = header.method.as_str().len() + header.raw_path().len() + 12;
    let fields: usize = header.headers.iter().map(|(name, value)| name.as_str().len() + value.len() + 4).sum();
    (line + fields + 2) as u64
}

/// The gateway reads the protocol of a request from its head.
impl RequestProtocol {
    /// Protocol of `request`: a WebSocket upgrade, a gRPC call, or plain HTTP by version.
    pub fn of(request: &RequestHeader) -> Self {
        let headers = &request.headers;

        let websocket = headers
            .get(header::UPGRADE)
            .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"websocket"));
        if websocket {
            return Self::WebSocket;
        }

        let grpc = headers.get(header::CONTENT_TYPE).is_some_and(|value| {
            value.as_bytes().get(..16).is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"application/grpc"))
        });
        if grpc {
            return Self::Grpc;
        }

        if request.version == http::Version::HTTP_2 {
            Self::Http2
        } else {
            Self::Http1
        }
    }
}

impl RouteProtocols {
    /// `415` when a gRPC-only route gets anything else, `426` for any other protocol the route
    /// does not accept.
    pub fn rejection(self, request: &RequestHeader) -> Option<GatewayError> {
        if self.accepts(RequestProtocol::of(request)) {
            return None;
        }

        Some(if self.is_grpc_only() {
            GatewayError::new(ErrorKind::UnsupportedMediaType)
        } else {
            GatewayError::explain(
                ErrorKind::Other(StatusCode::UPGRADE_REQUIRED),
                "This route does not accept the request protocol",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(method: &str, target: &[u8], headers: &[(&str, &str)]) -> RequestHeader {
        let mut header = RequestHeader::build(method, target, None).unwrap();
        for (name, value) in headers {
            header.append_header(name.to_string(), *value).unwrap();
        }
        header
    }

    #[test]
    fn origin_form_targets() {
        assert_eq!(Target::classify(&Method::GET, b"/"), Target::Origin);
        assert_eq!(Target::classify(&Method::GET, b"/a/b?c=d"), Target::Origin);
        assert_eq!(Target::classify(&Method::OPTIONS, b"*"), Target::Origin);
    }

    #[test]
    fn absolute_form_targets() {
        for target in [&b"http://api.example.com/x"[..], b"HTTPS://api.example.com:8443?q", b"http://localhost"] {
            assert_eq!(Target::classify(&Method::GET, target), Target::Absolute, "{target:?}");
        }
    }

    #[test]
    fn other_targets_are_invalid() {
        for target in [
            &b"admin/secret"[..],
            b"a",
            b"?q=1",
            b"%20/x",
            b"*",
            b"ftp://h/x",
            b"http:///x",
            b"http://u@h/x",
            b"\xff/x",
            b"",
        ] {
            assert_eq!(Target::classify(&Method::GET, target), Target::Invalid, "{target:?}");
        }
    }

    #[test]
    fn host_comes_from_the_host_header() {
        assert_eq!(
            request_host(&header("GET", b"/", &[("Host", "api.example.com:8080")])),
            Some("api.example.com:8080")
        );
        assert_eq!(request_host(&header("GET", b"/", &[])), None);
        assert_eq!(request_host(&header("GET", b"/", &[("Host", "")])), None);
        assert_eq!(request_host(&header("GET", b"/", &[("Host", " ")])), None);
        assert_eq!(request_host(&header("GET", b"/", &[("Host", ":8080")])), None);
    }

    #[test]
    fn head_size_counts_every_line() {
        let small = head_size(&header("GET", b"/", &[("Host", "a")]));
        let large = head_size(&header("GET", b"/", &[("Host", "a"), ("X-Big", &"v".repeat(1000))]));
        assert!(small < 64);
        assert!(large - small >= 1000);
    }

    fn request_with(headers: &[(&'static str, &'static str)], version: http::Version) -> RequestHeader {
        let mut req = RequestHeader::build("GET", b"/", None).unwrap();
        req.set_version(version);
        for (name, value) in headers {
            req.insert_header(*name, *value).unwrap();
        }
        req
    }

    #[test]
    fn request_protocol_classification() {
        let ws = request_with(&[("upgrade", "WebSocket"), ("connection", "upgrade")], http::Version::HTTP_11);
        assert_eq!(RequestProtocol::of(&ws), RequestProtocol::WebSocket);

        let grpc = request_with(&[("content-type", "application/grpc+proto")], http::Version::HTTP_2);
        assert_eq!(RequestProtocol::of(&grpc), RequestProtocol::Grpc);

        assert_eq!(
            RequestProtocol::of(&request_with(&[], http::Version::HTTP_2)),
            RequestProtocol::Http2
        );
        assert_eq!(
            RequestProtocol::of(&request_with(&[], http::Version::HTTP_11)),
            RequestProtocol::Http1
        );
    }

    #[test]
    fn protocol_rejection_status() {
        let plain = request_with(&[], http::Version::HTTP_11);

        let grpc_only = RouteProtocols::new(&["grpc".parse().unwrap()]);
        let error = grpc_only.rejection(&plain).unwrap();
        assert_eq!(StatusCode::from(error.kind), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let websocket = RouteProtocols::new(&["websocket".parse().unwrap()]);
        let error = websocket.rejection(&plain).unwrap();
        assert_eq!(StatusCode::from(error.kind), StatusCode::UPGRADE_REQUIRED);

        assert!(RouteProtocols::default().rejection(&plain).is_none());
    }
}
