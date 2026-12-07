//! Admin listener: Prometheus metrics and the `live`, `ready` and `startup` probes.

use async_trait::async_trait;
use http::{Method, Response, StatusCode, header};
use pingora::apps::http_app::ServeHttp;
use pingora::protocols::http::ServerSession;
use pingora::services::listening::Service;

use crate::config::{AdminConfig, ListenerAddress};
use crate::lifecycle;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Probe {
    Live,
    Ready,
    Startup,
}

impl Probe {
    pub fn passes(self) -> bool {
        match self {
            Self::Live => true,
            Self::Ready => lifecycle::is_ready(),
            Self::Startup => lifecycle::is_started(),
        }
    }

    /// Path of the probe under the `health` prefix.
    pub fn suffix(self) -> &'static str {
        match self {
            Self::Live => "/livez",
            Self::Ready => "/readyz",
            Self::Startup => "/startupz",
        }
    }

    fn from_suffix(suffix: &str) -> Option<Self> {
        [Self::Live, Self::Ready, Self::Startup].into_iter().find(|probe| probe.suffix() == suffix)
    }
}

impl std::str::FromStr for Probe {
    type Err = String;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        match name {
            "live" => Ok(Self::Live),
            "ready" => Ok(Self::Ready),
            "startup" => Ok(Self::Startup),
            _ => Err(format!("unknown probe '{name}', expected live, ready or startup")),
        }
    }
}

enum Endpoint {
    Metrics,
    Health(Probe),
}

pub struct AdminApp {
    metrics: Option<String>,
    health: Option<String>,
}

impl AdminApp {
    pub fn new(config: &AdminConfig) -> Self {
        Self {
            metrics: config.metrics.clone(),
            health: config.health.clone(),
        }
    }

    /// Listening service for the `master { admin { ... } }` block.
    pub fn service(config: &AdminConfig) -> Service<Self> {
        let mut service = Service::new("admin".to_string(), Self::new(config));
        service.threads = Some(1);

        match &config.listen {
            ListenerAddress::Tcp(addr) => service.add_tcp(&addr.to_string()),
            #[cfg(unix)]
            ListenerAddress::Uds(path) => service.add_uds(path, None),
        }

        service
    }

    fn endpoint(&self, path: &str) -> Option<Endpoint> {
        if self.metrics.as_deref() == Some(path) {
            return Some(Endpoint::Metrics);
        }

        let prefix = self.health.as_deref()?;
        let suffix = if prefix == "/" {
            Some(path)
        } else {
            path.strip_prefix(prefix)
        };
        suffix.and_then(Probe::from_suffix).map(Endpoint::Health)
    }
}

#[async_trait]
impl ServeHttp for AdminApp {
    async fn response(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let req = session.req_header();

        let Some(endpoint) = self.endpoint(req.uri.path()) else {
            return plain_response(StatusCode::NOT_FOUND, b"not found\n");
        };

        if req.method != Method::GET && req.method != Method::HEAD {
            return plain_response(StatusCode::METHOD_NOT_ALLOWED, b"method not allowed\n");
        }

        match endpoint {
            Endpoint::Health(probe) if probe.passes() => plain_response(StatusCode::OK, b"ok\n"),
            Endpoint::Health(_) => plain_response(StatusCode::SERVICE_UNAVAILABLE, b"unavailable\n"),
            Endpoint::Metrics => match crate::metrics::encode() {
                Ok((body, content_type)) => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, content_type)
                    .header(header::CONTENT_LENGTH, body.len())
                    .header(header::CACHE_CONTROL, "no-store")
                    .body(body)
                    .expect("valid metrics response"),
                Err(e) => {
                    tracing::error!("failed to encode metrics: {e}");
                    plain_response(StatusCode::INTERNAL_SERVER_ERROR, b"failed to encode metrics\n")
                },
            },
        }
    }
}

fn plain_response(status: StatusCode, body: &[u8]) -> Response<Vec<u8>> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CACHE_CONTROL, "no-store")
        .body(body.to_vec())
        .expect("valid admin response")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app(metrics: Option<&str>, health: Option<&str>) -> AdminApp {
        AdminApp {
            metrics: metrics.map(str::to_string),
            health: health.map(str::to_string),
        }
    }

    #[test]
    fn probes_at_the_root_by_default() {
        let admin = app(Some("/metrics"), Some(AdminConfig::DEFAULT_HEALTH_PATH));

        assert!(matches!(admin.endpoint("/metrics"), Some(Endpoint::Metrics)));
        assert!(matches!(admin.endpoint("/livez"), Some(Endpoint::Health(Probe::Live))));
        assert!(matches!(admin.endpoint("/readyz"), Some(Endpoint::Health(Probe::Ready))));
        assert!(matches!(admin.endpoint("/startupz"), Some(Endpoint::Health(Probe::Startup))));
        assert!(admin.endpoint("/ready").is_none());
        assert!(admin.endpoint("/health/ready").is_none());
        assert!(admin.endpoint("/other").is_none());
    }

    #[test]
    fn probes_under_a_prefix() {
        let admin = app(None, Some("/probes"));

        assert!(matches!(admin.endpoint("/probes/livez"), Some(Endpoint::Health(Probe::Live))));
        assert!(matches!(
            admin.endpoint("/probes/readyz"),
            Some(Endpoint::Health(Probe::Ready))
        ));
        assert!(matches!(
            admin.endpoint("/probes/startupz"),
            Some(Endpoint::Health(Probe::Startup))
        ));
        assert!(admin.endpoint("/readyz").is_none());
        assert!(admin.endpoint("/probesreadyz").is_none());
    }

    #[test]
    fn probe_paths_match_the_config() {
        for (prefix, probe) in [("/", "/readyz"), ("/probes", "/livez")] {
            let admin = app(None, Some(prefix));
            assert!(
                admin.endpoint(&AdminConfig::probe_path(prefix, probe)).is_some(),
                "{prefix} {probe}"
            );
        }
        assert!(AdminConfig::PROBES.iter().all(|probe| Probe::from_suffix(probe).is_some()));
    }

    #[test]
    fn disabled_endpoints_are_not_served() {
        assert!(app(None, Some("/")).endpoint("/metrics").is_none());
        assert!(app(Some("/metrics"), None).endpoint("/livez").is_none());
    }
}
