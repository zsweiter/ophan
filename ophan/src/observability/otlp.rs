//! OTLP/HTTP (JSON) export of the spans of each request: one `SERVER` span for the request and
//! one `CLIENT` span per attempt to reach the upstream.

use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ophan_net::http::client::Client;
use pingora::server::ShutdownWatch;
use pingora::services::background::BackgroundService;
use serde_json::{Value, json};
use tokio::sync::mpsc;

use crate::config::OtlpConfig;
use crate::metrics::TRACE_SPANS;
use crate::observability::trace::TraceContext;

static EXPORTER: OnceLock<OtlpExporter> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpanKind {
    Server,
    Client,
}

impl SpanKind {
    fn otlp(self) -> u8 {
        match self {
            Self::Server => 2,
            Self::Client => 3,
        }
    }
}

/// A finished span.
pub struct SpanRecord {
    pub trace: TraceContext,
    pub kind: SpanKind,
    pub name: String,
    pub start: SystemTime,
    pub end: SystemTime,
    pub attributes: Vec<(&'static str, AttributeValue)>,
    pub error: Option<String>,
}

pub enum AttributeValue {
    Str(String),
    Int(i64),
}

pub struct OtlpExporter {
    sender: mpsc::Sender<SpanRecord>,
    sample: f64,
}

impl OtlpExporter {
    const QUEUE: usize = 8_192;
    const BATCH: usize = 512;
    const FLUSH_EVERY: Duration = Duration::from_secs(2);
    const TIMEOUT: Duration = Duration::from_secs(5);

    /// Installs the exporter and returns the background service that sends the spans.
    pub fn install(config: &OtlpConfig, service_instance: &str) -> Option<OtlpService> {
        let (sender, receiver) = mpsc::channel(Self::QUEUE);
        if EXPORTER.set(Self { sender, sample: config.sample }).is_err() {
            return None;
        }

        let endpoint = if config.endpoint.ends_with("/v1/traces") {
            config.endpoint.clone()
        } else {
            format!("{}/v1/traces", config.endpoint.trim_end_matches('/'))
        };

        let service_name = std::env::var("OTEL_SERVICE_NAME")
            .ok()
            .filter(|name| !name.trim().is_empty())
            .unwrap_or_else(|| "ophan".to_string());

        Some(OtlpService {
            receiver: tokio::sync::Mutex::new(receiver),
            endpoint,
            resource: json!({
                "attributes": [
                    string_attribute("service.name", &service_name),
                    string_attribute("service.instance.id", service_instance),
                    string_attribute("service.version", env!("CARGO_PKG_VERSION")),
                ]
            }),
        })
    }

    #[inline]
    pub fn get() -> Option<&'static OtlpExporter> {
        EXPORTER.get()
    }

    /// Sampling decision for a trace started by ophan.
    pub fn sample_root(&self) -> bool {
        self.sample >= 1.0 || (self.sample > 0.0 && (uuid::Uuid::new_v4().as_u64_pair().0 as f64 / u64::MAX as f64) < self.sample)
    }

    /// Queues a span; dropped when the queue is full so requests never wait for the collector.
    pub fn record(&self, span: SpanRecord) {
        match self.sender.try_send(span) {
            Ok(()) => {},
            Err(_) => TRACE_SPANS.with_label_values(&["dropped"]).inc(),
        }
    }
}

pub struct OtlpService {
    receiver: tokio::sync::Mutex<mpsc::Receiver<SpanRecord>>,
    endpoint: String,
    resource: Value,
}

impl OtlpService {
    fn payload(&self, spans: &[SpanRecord]) -> Value {
        json!({
            "resourceSpans": [{
                "resource": self.resource,
                "scopeSpans": [{
                    "scope": { "name": "ophan", "version": env!("CARGO_PKG_VERSION") },
                    "spans": spans.iter().map(span_json).collect::<Vec<_>>(),
                }]
            }]
        })
    }

    async fn export(&self, client: &Client, spans: &mut Vec<SpanRecord>) {
        if spans.is_empty() {
            return;
        }

        let body = self.payload(spans).to_string();
        let count = spans.len() as u64;
        spans.clear();

        let result = client
            .post(self.endpoint.as_str())
            .body(body)
            .header(http::header::CONTENT_TYPE, "application/json")
            .timeout(OtlpExporter::TIMEOUT)
            .send()
            .await
            .and_then(|response| response.error_for_status());

        match result {
            Ok(_) => TRACE_SPANS.with_label_values(&["exported"]).inc_by(count),
            Err(e) => {
                TRACE_SPANS.with_label_values(&["failed"]).inc_by(count);
                tracing::warn!("failed to export {count} spans to {}: {e}", self.endpoint);
            },
        }
    }
}

#[async_trait::async_trait]
impl BackgroundService for OtlpService {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let client = Client::builder().tls().timeout(OtlpExporter::TIMEOUT).build();
        let mut receiver = self.receiver.lock().await;
        let mut batch = Vec::with_capacity(OtlpExporter::BATCH);
        let mut flush = tokio::time::interval(OtlpExporter::FLUSH_EVERY);
        flush.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    while let Ok(span) = receiver.try_recv() {
                        batch.push(span);
                    }
                    self.export(&client, &mut batch).await;
                    return;
                },
                _ = flush.tick() => self.export(&client, &mut batch).await,
                received = receiver.recv() => match received {
                    Some(span) => {
                        batch.push(span);
                        if batch.len() >= OtlpExporter::BATCH {
                            self.export(&client, &mut batch).await;
                        }
                    },
                    None => return,
                },
            }
        }
    }
}

fn unix_nanos(time: SystemTime) -> String {
    time.duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos().to_string()
}

fn string_attribute(key: &str, value: &str) -> Value {
    json!({ "key": key, "value": { "stringValue": value } })
}

fn span_json(span: &SpanRecord) -> Value {
    let attributes: Vec<Value> = span
        .attributes
        .iter()
        .map(|(key, value)| match value {
            AttributeValue::Str(s) => string_attribute(key, s),
            AttributeValue::Int(i) => json!({ "key": key, "value": { "intValue": i.to_string() } }),
        })
        .collect();

    let mut value = json!({
        "traceId": span.trace.trace_id_hex(),
        "spanId": span.trace.span_id_hex(),
        "name": span.name,
        "kind": span.kind.otlp(),
        "startTimeUnixNano": unix_nanos(span.start),
        "endTimeUnixNano": unix_nanos(span.end),
        "attributes": attributes,
    });

    if let Some(parent) = span.trace.parent_span_id {
        value["parentSpanId"] = json!(format!("{parent:016x}"));
    }

    if let Some(error) = &span.error {
        value["status"] = json!({ "code": 2, "message": error });
    }

    value
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn span_follows_the_otlp_json_mapping() {
        let start = UNIX_EPOCH + Duration::from_secs(10);
        let span = SpanRecord {
            trace: TraceContext {
                trace_id: 0xabc,
                parent_span_id: Some(7),
                span_id: 0x2a,
                sampled: true,
            },
            kind: SpanKind::Server,
            name: "GET /api/*".into(),
            start,
            end: start + Duration::from_millis(3),
            attributes: vec![
                ("http.request.method", AttributeValue::Str("GET".into())),
                ("http.response.status_code", AttributeValue::Int(502)),
            ],
            error: Some("upstream connect failed".into()),
        };

        let value = span_json(&span);
        assert_eq!(value["traceId"], "00000000000000000000000000000abc");
        assert_eq!(value["spanId"], "000000000000002a");
        assert_eq!(value["parentSpanId"], "0000000000000007");
        assert_eq!(value["kind"], 2);
        assert_eq!(value["startTimeUnixNano"], "10000000000");
        assert_eq!(value["endTimeUnixNano"], "10003000000");
        assert_eq!(value["attributes"][1]["value"]["intValue"], "502");
        assert_eq!(value["status"]["code"], 2);
    }

    #[test]
    fn root_span_has_no_parent() {
        let span = SpanRecord {
            trace: TraceContext { trace_id: 1, parent_span_id: None, span_id: 2, sampled: true },
            kind: SpanKind::Client,
            name: "GET".into(),
            start: UNIX_EPOCH,
            end: UNIX_EPOCH,
            attributes: Vec::new(),
            error: None,
        };
        let value = span_json(&span);
        assert!(value.get("parentSpanId").is_none());
        assert_eq!(value["kind"], 3);
        assert!(value.get("status").is_none());
    }
}
