//! Checks on the request head: the form of the request target, the presence of a host and the
//! size of the head before a request is routed, and the protocol a route accepts after.

use http::{Method, StatusCode};
use ophan_net::http::utils::strip_port;
use pingora::http::RequestHeader;

use http::uri::Authority;
use ophan_net::http::Scheme;

use crate::config::{RequestProtocol, RouteProtocols};
use crate::gateway::error::{ErrorKind, GatewayError};
use crate::middlewares::cors::CorsConfig;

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

impl RouteProtocols {
    /// `415` when a gRPC-only route gets anything else, `426` for any other protocol the route
    /// does not accept.
    pub fn check(self, proto: RequestProtocol) -> Option<GatewayError> {
        if self.accepts(proto) {
            return None;
        }

        Some(if self.is_grpc_only() {
            GatewayError::new(ErrorKind::UnsupportedMediaType)
        } else if self.is_any() {
            GatewayError::explain(
                ErrorKind::Other(StatusCode::UPGRADE_REQUIRED),
                "WebSocket is not enabled on this route: add \"websocket\" to its protocols",
            )
        } else {
            GatewayError::explain(
                ErrorKind::Other(StatusCode::UPGRADE_REQUIRED),
                "This route does not accept the request protocol",
            )
        })
    }
}

/// Rejects cross-site WebSocket upgrades with `403 Forbidden` to mitigate Cross-Site
/// WebSocket Hijacking (browsers do not enforce CORS on WebSocket handshakes).
///
/// Allows the handshake when:
/// - The request is not a WebSocket upgrade.
/// - `Origin` is absent (non-browser clients).
/// - `Origin` is permitted by the route's CORS policy (`allow_origins`).
/// - `Origin` has the scheme, host and port the request was sent to.
pub fn cross_origin_upgrade(
    request: &RequestHeader,
    protocol: RequestProtocol,
    scheme: Scheme,
    cors: Option<&CorsConfig>,
) -> Option<GatewayError> {
    if protocol != RequestProtocol::WebSocket {
        return None;
    }

    let origin = request.headers.get(http::header::ORIGIN)?.as_bytes();
    let allowed_by_cors = cors.is_some_and(|cors| cors.allow_origins.matches(origin));
    if allowed_by_cors || same_origin(origin, request, scheme) {
        return None;
    }

    Some(GatewayError::explain(
        ErrorKind::Forbidden,
        "WebSocket handshake from another origin: allow it with the route's cors allow_origins",
    ))
}

/// Whether `origin` has the scheme, host and port the request was sent to.
fn same_origin(origin: &[u8], request: &RequestHeader, scheme: Scheme) -> bool {
    let Some((origin_scheme, origin_authority)) = Scheme::split_origin(origin) else {
        return false;
    };
    let Ok(origin_authority) = Authority::try_from(origin_authority) else {
        return false;
    };

    let target = request
        .uri
        .authority()
        .cloned()
        .or_else(|| request.headers.get(http::header::HOST).and_then(|host| Authority::try_from(host.as_bytes()).ok()));
    let Some(target) = target else {
        return false;
    };

    origin_scheme == scheme
        && origin_authority.port_u16().unwrap_or(origin_scheme.default_port())
            == target.port_u16().unwrap_or(scheme.default_port())
        && origin_authority.host().eq_ignore_ascii_case(target.host())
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
        assert_eq!(RequestProtocol::from(&ws), RequestProtocol::WebSocket);

        let grpc = request_with(&[("content-type", "application/grpc+proto")], http::Version::HTTP_2);
        assert_eq!(RequestProtocol::from(&grpc), RequestProtocol::Grpc);

        assert_eq!(
            RequestProtocol::from(&request_with(&[], http::Version::HTTP_2)),
            RequestProtocol::Http2
        );
        assert_eq!(
            RequestProtocol::from(&request_with(&[], http::Version::HTTP_11)),
            RequestProtocol::Http1
        );
    }

    #[test]
    fn protocol_rejection_status() {
        let plain = request_with(&[], http::Version::HTTP_11);

        let grpc_only = RouteProtocols::new(&["grpc".parse().unwrap()]);
        let error = grpc_only.check(RequestProtocol::from(&plain)).unwrap();
        assert_eq!(StatusCode::from(error.kind), StatusCode::UNSUPPORTED_MEDIA_TYPE);

        let websocket = RouteProtocols::new(&["websocket".parse().unwrap()]);
        let error = websocket.check(RequestProtocol::from(&plain)).unwrap();
        assert_eq!(StatusCode::from(error.kind), StatusCode::UPGRADE_REQUIRED);

        assert!(RouteProtocols::default().check(RequestProtocol::from(&plain)).is_none());
    }

    fn origin_check(request: &RequestHeader, scheme: Scheme, cors: Option<&CorsConfig>) -> Option<GatewayError> {
        cross_origin_upgrade(request, RequestProtocol::from(request), scheme, cors)
    }

    #[test]
    fn websocket_is_what_pingora_tunnels() {
        let classify = |method: &str, version, headers: &[(&'static str, &'static str)]| {
            let mut request = RequestHeader::build(method, b"/ws", None).unwrap();
            request.set_version(version);
            for (name, value) in headers {
                request.insert_header(*name, *value).unwrap();
            }
            RequestProtocol::from(&request)
        };
        let v11 = http::Version::HTTP_11;

        assert_eq!(classify("GET", v11, &[("upgrade", "websocket")]), RequestProtocol::WebSocket);
        assert_eq!(classify("POST", v11, &[("upgrade", "WebSocket")]), RequestProtocol::WebSocket);
        assert_eq!(
            classify("GET", v11, &[("upgrade", "websocket"), ("connection", "upgrade")]),
            RequestProtocol::WebSocket
        );
        assert_eq!(
            classify("GET", http::Version::HTTP_10, &[("upgrade", "websocket")]),
            RequestProtocol::Http1
        );
        assert_eq!(classify("GET", v11, &[("upgrade", "h2c")]), RequestProtocol::Http1);
        assert_eq!(classify("GET", v11, &[("upgrade", "websocket, foo")]), RequestProtocol::Http1);
    }

    fn handshake(host: &'static str, origin: Option<&'static str>) -> RequestHeader {
        let mut headers = vec![("upgrade", "websocket"), ("connection", "upgrade"), ("host", host)];
        if let Some(origin) = origin {
            headers.push(("origin", origin));
        }
        request_with(&headers, http::Version::HTTP_11)
    }

    #[test]
    fn default_route_rejects_websocket() {
        let error = RouteProtocols::default().check(RequestProtocol::from(&handshake("app.test", None))).unwrap();
        assert_eq!(StatusCode::from(error.kind), StatusCode::UPGRADE_REQUIRED);

        let listed = RouteProtocols::new(&["http1".parse().unwrap(), "websocket".parse().unwrap()]);
        assert!(listed.check(RequestProtocol::from(&handshake("app.test", None))).is_none());
    }

    #[test]
    fn same_origin_handshakes_pass() {
        for (host, origin, scheme) in [
            ("app.test", "http://app.test", Scheme::Http),
            ("app.test:80", "http://app.test", Scheme::Http),
            ("APP.test:8080", "http://app.TEST:8080", Scheme::Http),
            ("app.test", "https://app.test", Scheme::Https),
            ("[::1]:5173", "http://[::1]:5173", Scheme::Http),
        ] {
            assert!(
                origin_check(&handshake(host, Some(origin)), scheme, None).is_none(),
                "{host} {origin}"
            );
        }
        assert!(origin_check(&handshake("app.test", None), Scheme::Http, None).is_none());
    }

    #[test]
    fn cross_origin_handshakes_are_forbidden() {
        for (host, origin, scheme) in [
            ("app.test", "https://evil.test", Scheme::Https),
            ("app.test", "http://app.test", Scheme::Https),
            ("app.test:8080", "http://app.test:8081", Scheme::Http),
            ("app.test", "null", Scheme::Http),
            ("app.test", "http://app.test.evil.test", Scheme::Http),
        ] {
            let error = origin_check(&handshake(host, Some(origin)), scheme, None).expect(origin);
            assert_eq!(StatusCode::from(error.kind), StatusCode::FORBIDDEN, "{host} {origin}");
        }
    }

    #[test]
    fn cors_allow_origins_admit_other_origins() {
        let cors = CorsConfig {
            allow_origins: crate::middlewares::cors::AllowedOrigins::try_from(vec!["https://app.test".to_string()]).unwrap(),
            ..CorsConfig::default()
        };
        let request = handshake("api.test", Some("https://app.test"));
        assert!(origin_check(&request, Scheme::Https, Some(&cors)).is_none());

        let request = handshake("api.test", Some("https://evil.test"));
        assert!(origin_check(&request, Scheme::Https, Some(&cors)).is_some());
    }

    #[test]
    fn plain_requests_are_not_origin_checked() {
        let request = request_with(
            &[("host", "app.test"), ("origin", "https://evil.test")],
            http::Version::HTTP_11,
        );
        assert!(origin_check(&request, Scheme::Https, None).is_none());
    }
}
