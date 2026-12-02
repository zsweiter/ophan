//! W3C Trace Context and B3 propagation.

use http::{HeaderMap, HeaderValue};

use crate::config::TracePropagation;
use crate::logging::access::write_hex;

pub const TRACEPARENT: &str = "traceparent";
pub const B3: &str = "b3";
const B3_TRACE_ID: &str = "x-b3-traceid";
const B3_SPAN_ID: &str = "x-b3-spanid";
const B3_SAMPLED: &str = "x-b3-sampled";
const B3_FLAGS: &str = "x-b3-flags";
const B3_PARENT_SPAN_ID: &str = "x-b3-parentspanid";

/// B3 multi headers, removed when ophan sends its own single `b3` header.
pub const B3_MULTI: [&str; 5] = [B3_TRACE_ID, B3_SPAN_ID, B3_PARENT_SPAN_ID, B3_SAMPLED, B3_FLAGS];

/// Trace of one request as seen by ophan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraceContext {
    pub trace_id: u128,
    /// Span of the caller, `None` when ophan started the trace.
    pub parent_span_id: Option<u64>,
    /// Span of ophan itself, the parent of the upstream request.
    pub span_id: u64,
    pub sampled: bool,
}

impl TraceContext {
    /// The incoming trace, W3C before B3, or `None` when the request carries none.
    pub fn extract(headers: &HeaderMap, propagation: TracePropagation) -> Option<Self> {
        let incoming = propagation
            .w3c
            .then(|| headers.get(TRACEPARENT).and_then(parse_traceparent))
            .flatten()
            .or_else(|| propagation.b3.then(|| parse_b3(headers)).flatten())?;

        Some(Self {
            trace_id: incoming.trace_id,
            parent_span_id: Some(incoming.span_id),
            span_id: random_span_id(),
            sampled: incoming.sampled,
        })
    }

    /// A new trace started by ophan.
    pub fn root(sampled: bool) -> Self {
        let mut trace_id = uuid::Uuid::new_v4().as_u128();
        if trace_id == 0 {
            trace_id = 1;
        }
        Self {
            trace_id,
            parent_span_id: None,
            span_id: random_span_id(),
            sampled,
        }
    }

    /// A span of the same trace whose parent is this one.
    pub fn child(&self) -> Self {
        Self {
            trace_id: self.trace_id,
            parent_span_id: Some(self.span_id),
            span_id: random_span_id(),
            sampled: self.sampled,
        }
    }

    pub fn trace_id_hex(&self) -> String {
        format!("{:032x}", self.trace_id)
    }

    pub fn span_id_hex(&self) -> String {
        format!("{:016x}", self.span_id)
    }

    /// `traceparent` for the upstream request, with ophan's span as the parent.
    pub fn traceparent(&self) -> HeaderValue {
        let mut value = Vec::with_capacity(55);
        value.extend_from_slice(b"00-");
        write_hex(&mut value, self.trace_id, 32);
        value.push(b'-');
        write_hex(&mut value, u128::from(self.span_id), 16);
        value.extend_from_slice(if self.sampled { b"-01" } else { b"-00" });
        HeaderValue::from_maybe_shared(bytes::Bytes::from(value)).expect("hex is a valid header value")
    }

    /// Single `b3` header for the upstream request.
    pub fn b3(&self) -> HeaderValue {
        let mut value = Vec::with_capacity(51);
        write_hex(&mut value, self.trace_id, 32);
        value.push(b'-');
        write_hex(&mut value, u128::from(self.span_id), 16);
        value.extend_from_slice(if self.sampled { b"-1" } else { b"-0" });
        HeaderValue::from_maybe_shared(bytes::Bytes::from(value)).expect("hex is a valid header value")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Incoming {
    trace_id: u128,
    span_id: u64,
    sampled: bool,
}

fn random_span_id() -> u64 {
    loop {
        let id = uuid::Uuid::new_v4().as_u64_pair().0;
        if id != 0 {
            return id;
        }
    }
}

fn hex_u128(s: &str) -> Option<u128> {
    if !s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return None;
    }
    u128::from_str_radix(s, 16).ok()
}

fn hex_u64(s: &str) -> Option<u64> {
    hex_u128(s).and_then(|v| u64::try_from(v).ok())
}

/// `version-traceid-parentid-flags`, lowercase hex; unknown versions may append fields.
fn parse_traceparent(value: &HeaderValue) -> Option<Incoming> {
    let value = value.to_str().ok()?.trim();
    let mut parts = value.splitn(5, '-');
    let version = parts.next()?;
    let trace = parts.next()?;
    let span = parts.next()?;
    let flags = parts.next()?;
    let rest = parts.next();

    if version.len() != 2 || version == "ff" || trace.len() != 32 || span.len() != 16 || flags.len() != 2 {
        return None;
    }
    hex_u64(version)?;
    if version == "00" && rest.is_some() {
        return None;
    }

    let trace_id = hex_u128(trace).filter(|&id| id != 0)?;
    let span_id = hex_u64(span).filter(|&id| id != 0)?;
    let flags = hex_u64(flags)?;

    Some(Incoming { trace_id, span_id, sampled: flags & 1 == 1 })
}

fn parse_b3(headers: &HeaderMap) -> Option<Incoming> {
    if let Some(single) = headers.get(B3).and_then(|v| v.to_str().ok()) {
        let mut parts = single.trim().split('-');
        let trace = parts.next()?;
        let span = parts.next()?;
        let sampled = parts.next().is_none_or(|s| s == "1" || s == "d");
        return b3_ids(trace, span).map(|(trace_id, span_id)| Incoming { trace_id, span_id, sampled });
    }

    let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::trim);
    let (trace_id, span_id) = b3_ids(header(B3_TRACE_ID)?, header(B3_SPAN_ID)?)?;
    let sampled = header(B3_FLAGS) == Some("1") || header(B3_SAMPLED).is_none_or(|s| s == "1" || s == "true");

    Some(Incoming { trace_id, span_id, sampled })
}

fn b3_ids(trace: &str, span: &str) -> Option<(u128, u64)> {
    if !(trace.len() == 16 || trace.len() == 32) || span.len() != 16 {
        return None;
    }

    let trace_id = hex_u128(&trace.to_ascii_lowercase()).filter(|&id| id != 0)?;
    let span_id = hex_u64(&span.to_ascii_lowercase()).filter(|&id| id != 0)?;
    Some((trace_id, span_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    const W3C: TracePropagation = TracePropagation { w3c: true, b3: false };
    const BOTH: TracePropagation = TracePropagation { w3c: true, b3: true };

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.insert(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn extracts_w3c_traceparent() {
        let h = headers(&[(TRACEPARENT, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01")]);
        let trace = TraceContext::extract(&h, W3C).unwrap();

        assert_eq!(trace.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(trace.parent_span_id, Some(0x00f067aa0ba902b7));
        assert_ne!(trace.span_id, 0x00f067aa0ba902b7);
        assert!(trace.sampled);
    }

    #[test]
    fn rejects_invalid_traceparent() {
        for value in [
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
            "00-4bf92f3577b34da6a3ce929d0e0e473-00f067aa0ba902b7-01",
            "garbage",
        ] {
            assert!(
                TraceContext::extract(&headers(&[(TRACEPARENT, value)]), W3C).is_none(),
                "{value}"
            );
        }
    }

    #[test]
    fn future_versions_may_append_fields() {
        let h = headers(&[(TRACEPARENT, "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00-what")]);
        let trace = TraceContext::extract(&h, W3C).unwrap();
        assert!(!trace.sampled);
    }

    #[test]
    fn b3_only_when_enabled() {
        let h = headers(&[(B3, "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1")]);
        assert!(TraceContext::extract(&h, W3C).is_none());

        let trace = TraceContext::extract(&h, BOTH).unwrap();
        assert_eq!(trace.trace_id_hex(), "80f198ee56343ba864fe8b2a57d3eff7");
        assert_eq!(trace.parent_span_id, Some(0xe457b5a2e4d86bd1));
    }

    #[test]
    fn b3_multi_headers_and_short_trace_ids() {
        let h = headers(&[(B3_TRACE_ID, "a3ce929d0e0e4736"), (B3_SPAN_ID, "00f067aa0ba902b7"), (B3_SAMPLED, "0")]);
        let trace = TraceContext::extract(&h, BOTH).unwrap();
        assert_eq!(trace.trace_id_hex(), "0000000000000000a3ce929d0e0e4736");
        assert!(!trace.sampled);
    }

    #[test]
    fn w3c_wins_over_b3() {
        let h = headers(&[
            (TRACEPARENT, "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01"),
            (B3, "80f198ee56343ba864fe8b2a57d3eff7-e457b5a2e4d86bd1-1"),
        ]);
        assert_eq!(
            TraceContext::extract(&h, BOTH).unwrap().trace_id_hex(),
            "4bf92f3577b34da6a3ce929d0e0e4736"
        );
    }

    #[test]
    fn outgoing_headers_use_ophan_span() {
        let trace = TraceContext {
            trace_id: 0xabc,
            parent_span_id: Some(1),
            span_id: 0x2a,
            sampled: true,
        };
        assert_eq!(trace.traceparent(), "00-00000000000000000000000000000abc-000000000000002a-01");
        assert_eq!(trace.b3(), "00000000000000000000000000000abc-000000000000002a-1");
    }

    #[test]
    fn root_traces_have_ids() {
        let trace = TraceContext::root(false);
        assert_ne!(trace.trace_id, 0);
        assert_ne!(trace.span_id, 0);
        assert!(trace.parent_span_id.is_none());
    }

    #[test]
    fn child_span_continues_the_trace() {
        let server = TraceContext::root(true);
        let client = server.child();
        assert_eq!(client.trace_id, server.trace_id);
        assert_eq!(client.parent_span_id, Some(server.span_id));
        assert_ne!(client.span_id, server.span_id);
        assert!(client.sampled);
    }
}
