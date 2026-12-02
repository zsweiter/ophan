//! Access log: one line per request.
//!
//! Each worker thread formats its lines into its own buffer, with no allocation per field. Full
//! buffers go to a writer thread, which also flushes the partial ones every
//! [`AccessLog::FLUSH_EVERY`], so the file receives one `write` per batch instead of one per
//! request and no thread spins waiting for lines.

use std::fmt::Display;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::LogFormat;

static ACCESS_LOG: OnceLock<AccessLog> = OnceLock::new();
static NEXT_SHARD: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static SHARD: usize = NEXT_SHARD.fetch_add(1, Ordering::Relaxed) % AccessLog::SHARDS;
}

type Shard = Mutex<Vec<u8>>;

enum Message {
    Lines(Vec<u8>),
    /// Flush every buffer and stop.
    Stop,
}

pub struct AccessLog {
    format: LogFormat,
    shards: Arc<[Shard]>,
    sender: SyncSender<Message>,
}

/// Flushes the access log and stops its writer thread when dropped.
pub struct AccessLogGuard {
    sender: SyncSender<Message>,
    writer: Option<JoinHandle<()>>,
}

impl Drop for AccessLogGuard {
    fn drop(&mut self) {
        if self.sender.send(Message::Stop).is_ok()
            && let Some(writer) = self.writer.take()
        {
            let _ = writer.join();
        }
    }
}

/// One served request.
pub struct AccessEntry<'a> {
    pub request_id: &'a str,
    /// The `X-Request-Id` an untrusted client sent, replaced by ophan's own.
    pub client_request_id: Option<&'a str>,
    pub trace_id: Option<u128>,
    pub gateway: &'a str,
    /// `None` when unknown, such as a Unix socket request refused before its client header was read.
    pub client: Option<IpAddr>,
    pub method: &'a str,
    pub path: &'a str,
    pub route: Option<&'a str>,
    pub upstream: Option<&'a str>,
    pub backend: Option<&'a dyn Display>,
    /// `0` when no response was written.
    pub status: u16,
    pub bytes_sent: usize,
    pub duration: Duration,
    pub error: Option<&'a dyn Display>,
}

impl AccessLog {
    const SHARDS: usize = 64;
    /// A buffer is handed to the writer once it holds this many bytes.
    const BATCH_BYTES: usize = 64 * 1024;
    /// Full buffers waiting for the writer; more are dropped so requests never wait.
    const QUEUE: usize = 64;
    const FLUSH_EVERY: Duration = Duration::from_millis(200);

    pub fn install<W: Write + Send + 'static>(sink: W, format: LogFormat) -> Option<AccessLogGuard> {
        let shards: Arc<[Shard]> = (0..Self::SHARDS).map(|_| Mutex::new(Vec::new())).collect();
        let (sender, receiver) = mpsc::sync_channel(Self::QUEUE);

        let log = Self { format, shards: Arc::clone(&shards), sender: sender.clone() };
        if ACCESS_LOG.set(log).is_err() {
            tracing::warn!("access log already installed");
            return None;
        }

        let writer = std::thread::Builder::new()
            .name("access-log".into())
            .spawn(move || Self::run_writer(sink, receiver, &shards))
            .map_err(|e| tracing::error!("failed to start the access log writer: {e}"))
            .ok();

        Some(AccessLogGuard { sender, writer })
    }

    #[inline]
    pub fn get() -> Option<&'static AccessLog> {
        ACCESS_LOG.get()
    }

    pub fn write(&self, entry: &AccessEntry) {
        let shard = SHARD.with(|shard| *shard);
        let full = {
            let mut buffer = self.shards[shard].lock().unwrap_or_else(|e| e.into_inner());
            if buffer.capacity() == 0 {
                buffer.reserve(Self::BATCH_BYTES + 1024);
            }

            match self.format {
                LogFormat::Json => entry.write_json(&mut buffer, SystemTime::now()),
                LogFormat::Text => entry.write_text(&mut buffer, SystemTime::now()),
            }

            (buffer.len() >= Self::BATCH_BYTES)
                .then(|| std::mem::replace(&mut *buffer, Vec::with_capacity(Self::BATCH_BYTES + 1024)))
        };

        if let Some(lines) = full
            && let Err(TrySendError::Full(_)) = self.sender.try_send(Message::Lines(lines))
        {
            crate::metrics::ACCESS_LOG_DROPPED.inc();
        }
    }

    fn run_writer<W: Write>(mut sink: W, receiver: Receiver<Message>, shards: &[Shard]) {
        let mut write = |lines: &[u8]| {
            if let Err(e) = sink.write_all(lines).and_then(|()| sink.flush()) {
                tracing::error!("failed to write the access log: {e}");
            }
        };

        let flush_shards = |write: &mut dyn FnMut(&[u8])| {
            for shard in shards {
                let lines = {
                    let mut buffer = shard.lock().unwrap_or_else(|e| e.into_inner());
                    if buffer.is_empty() {
                        continue;
                    }
                    std::mem::take(&mut *buffer)
                };
                write(&lines);
            }
        };

        loop {
            match receiver.recv_timeout(Self::FLUSH_EVERY) {
                Ok(Message::Lines(lines)) => write(&lines),
                Ok(Message::Stop) | Err(RecvTimeoutError::Disconnected) => {
                    while let Ok(Message::Lines(lines)) = receiver.try_recv() {
                        write(&lines);
                    }
                    flush_shards(&mut write);
                    return;
                },
                Err(RecvTimeoutError::Timeout) => flush_shards(&mut write),
            }
        }
    }
}

impl AccessEntry<'_> {
    fn write_duration_ms(&self, buffer: &mut Vec<u8>) {
        let micros = self.duration.as_micros();
        let mut itoa = itoa::Buffer::new();
        buffer.extend_from_slice(itoa.format(micros / 1_000).as_bytes());
        let fraction = (micros % 1_000) as u16;
        if fraction != 0 {
            let digits = [b'.', b'0' + (fraction / 100) as u8, b'0' + (fraction / 10 % 10) as u8, b'0' + (fraction % 10) as u8];
            let len = digits.iter().rposition(|&d| d != b'0').map_or(1, |i| i + 1);
            buffer.extend_from_slice(&digits[..len]);
        }
    }

    fn write_json(&self, buffer: &mut Vec<u8>, now: SystemTime) {
        buffer.extend_from_slice(br#"{"timestamp":""#);
        write_rfc3339(buffer, now);
        buffer.extend_from_slice(br#"","request_id":"#);
        json_string(buffer, self.request_id);
        if let Some(client_request_id) = self.client_request_id {
            buffer.extend_from_slice(br#","client_request_id":"#);
            json_string(buffer, client_request_id);
        }
        if let Some(trace_id) = self.trace_id {
            buffer.extend_from_slice(br#","trace_id":""#);
            write_hex(buffer, trace_id, 32);
            buffer.push(b'"');
        }
        buffer.extend_from_slice(br#","gateway":"#);
        json_string(buffer, self.gateway);
        if let Some(client) = self.client {
            buffer.extend_from_slice(br#","client":""#);
            let _ = write!(buffer, "{client}");
            buffer.push(b'"');
        }
        buffer.extend_from_slice(br#","method":"#);
        json_string(buffer, self.method);
        buffer.extend_from_slice(br#","path":"#);
        json_string(buffer, self.path);
        for (key, value) in [(&br#","route":"#[..], self.route), (br#","upstream":"#, self.upstream)] {
            if let Some(value) = value {
                buffer.extend_from_slice(key);
                json_string(buffer, value);
            }
        }
        if let Some(backend) = self.backend {
            buffer.extend_from_slice(br#","backend":""#);
            let _ = write!(buffer, "{backend}");
            buffer.push(b'"');
        }
        let mut itoa = itoa::Buffer::new();
        buffer.extend_from_slice(br#","status":"#);
        buffer.extend_from_slice(itoa.format(self.status).as_bytes());
        buffer.extend_from_slice(br#","bytes_sent":"#);
        buffer.extend_from_slice(itoa.format(self.bytes_sent).as_bytes());
        buffer.extend_from_slice(br#","duration_ms":"#);
        self.write_duration_ms(buffer);
        if let Some(error) = self.error {
            buffer.extend_from_slice(br#","error":"#);
            json_string(buffer, error.to_string().trim());
        }
        buffer.extend_from_slice(b"}\n");
    }

    fn write_text(&self, buffer: &mut Vec<u8>, now: SystemTime) {
        write_rfc3339(buffer, now);
        let _ = match self.client {
            Some(client) => write!(buffer, " {client}"),
            None => write!(buffer, " -"),
        };
        let _ = write!(
            buffer,
            " \"{} {}\" {} {} ",
            self.method,
            self.path.escape_debug(),
            self.status,
            self.bytes_sent
        );
        self.write_duration_ms(buffer);
        let _ = write!(buffer, "ms id={}", self.request_id);
        if let Some(client_request_id) = self.client_request_id {
            let _ = write!(buffer, " client_id={}", client_request_id.escape_debug());
        }
        if let Some(trace_id) = self.trace_id {
            buffer.extend_from_slice(b" trace=");
            write_hex(buffer, trace_id, 32);
        }
        let _ = write!(buffer, " gateway={}", self.gateway);
        for (key, value) in [("route", self.route), ("upstream", self.upstream)] {
            if let Some(value) = value {
                let _ = write!(buffer, " {key}={}", value.escape_debug());
            }
        }
        if let Some(backend) = self.backend {
            let _ = write!(buffer, " backend={backend}");
        }
        if let Some(error) = self.error {
            let _ = write!(buffer, " error=\"{}\"", error.to_string().trim().escape_debug());
        }
        buffer.push(b'\n');
    }
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Lowercase hex of the low `digits * 4` bits of `value`, zero padded.
pub fn write_hex(buffer: &mut Vec<u8>, value: u128, digits: usize) {
    for i in (0..digits).rev() {
        buffer.push(HEX[((value >> (i * 4)) & 0xf) as usize]);
    }
}

fn json_string(buffer: &mut Vec<u8>, value: &str) {
    buffer.push(b'"');
    let bytes = value.as_bytes();
    let mut start = 0;
    for (i, &b) in bytes.iter().enumerate() {
        let escape: &[u8] = match b {
            b'"' => b"\\\"",
            b'\\' => b"\\\\",
            b'\n' => b"\\n",
            b'\r' => b"\\r",
            b'\t' => b"\\t",
            0..=0x1f => {
                buffer.extend_from_slice(&bytes[start..i]);
                buffer.extend_from_slice(b"\\u00");
                buffer.push(HEX[(b >> 4) as usize]);
                buffer.push(HEX[(b & 0xf) as usize]);
                start = i + 1;
                continue;
            },
            _ => continue,
        };
        buffer.extend_from_slice(&bytes[start..i]);
        buffer.extend_from_slice(escape);
        start = i + 1;
    }
    buffer.extend_from_slice(&bytes[start..]);
    buffer.push(b'"');
}

fn push_digits(buffer: &mut Vec<u8>, value: u64, width: usize) {
    for i in (0..width).rev() {
        buffer.push(b'0' + (value / 10u64.pow(i as u32) % 10) as u8);
    }
}

/// UTC timestamp with milliseconds, such as `2026-11-30T03:48:53.120Z`.
pub fn write_rfc3339(buffer: &mut Vec<u8>, time: SystemTime) {
    let since_epoch = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since_epoch.as_secs();
    let (days, rem) = (secs / 86_400, secs % 86_400);

    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);

    push_digits(buffer, year as u64, 4);
    buffer.push(b'-');
    push_digits(buffer, month as u64, 2);
    buffer.push(b'-');
    push_digits(buffer, day as u64, 2);
    buffer.push(b'T');
    push_digits(buffer, rem / 3_600, 2);
    buffer.push(b':');
    push_digits(buffer, rem % 3_600 / 60, 2);
    buffer.push(b':');
    push_digits(buffer, rem % 60, 2);
    buffer.push(b'.');
    push_digits(buffer, u64::from(since_epoch.subsec_millis()), 3);
    buffer.push(b'Z');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rfc3339(time: SystemTime) -> String {
        let mut buffer = Vec::new();
        write_rfc3339(&mut buffer, time);
        String::from_utf8(buffer).unwrap()
    }

    fn entry() -> AccessEntry<'static> {
        AccessEntry {
            request_id: "req-1",
            client_request_id: None,
            trace_id: Some(0x4bf92f3577b34da6a3ce929d0e0e4736),
            gateway: "gw",
            client: Some("203.0.113.7".parse().unwrap()),
            method: "GET",
            path: "/api/\"x\"",
            route: Some("/api/*"),
            upstream: Some("api"),
            backend: Some(&"10.0.0.1:8080"),
            status: 200,
            bytes_sent: 12,
            duration: Duration::from_micros(1_500),
            error: None,
        }
    }

    fn json(entry: &AccessEntry) -> (String, serde_json::Value) {
        let mut buffer = Vec::new();
        entry.write_json(&mut buffer, UNIX_EPOCH);
        let line = String::from_utf8(buffer).unwrap();
        let value = serde_json::from_str(line.trim_end()).unwrap();
        (line, value)
    }

    #[test]
    fn rfc3339_formats_utc() {
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_millis(1_764_474_533_120)),
            "2025-11-30T03:48:53.120Z"
        );
        assert_eq!(rfc3339(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            rfc3339(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "2000-02-29T00:00:00.000Z"
        );
    }

    #[test]
    fn json_line_is_valid_and_escaped() {
        let (line, value) = json(&entry());

        assert_eq!(value["path"], "/api/\"x\"");
        assert_eq!(value["status"], 200);
        assert_eq!(value["duration_ms"], 1.5);
        assert_eq!(value["trace_id"], "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(value["backend"], "10.0.0.1:8080");
        assert_eq!(value["timestamp"], "1970-01-01T00:00:00.000Z");
        assert!(value.get("error").is_none());
        assert!(line.ends_with('\n'));
    }

    #[test]
    fn client_request_id_is_logged_beside_ours() {
        assert!(json(&entry()).1.get("client_request_id").is_none());

        let mut e = entry();
        e.client_request_id = Some("client-\"42\"");
        assert_eq!(json(&e).1["client_request_id"], "client-\"42\"");

        let mut buffer = Vec::new();
        e.write_text(&mut buffer, UNIX_EPOCH);
        let line = String::from_utf8(buffer).unwrap();
        assert!(line.contains(" id=req-1 client_id=client-\\\"42\\\""), "{line}");
    }

    #[test]
    fn json_escapes_control_characters() {
        let mut e = entry();
        let error = "bad\u{1}\nline";
        e.error = Some(&error);
        e.path = "/tab\there\\";
        let (_, value) = json(&e);
        assert_eq!(value["error"], "bad\u{1}\nline");
        assert_eq!(value["path"], "/tab\there\\");
    }

    #[test]
    fn durations_keep_microseconds() {
        for (micros, expected) in [(0, 0.0), (7, 0.007), (1_000, 1.0), (1_230, 1.23), (2_000_001, 2000.001)] {
            let mut e = entry();
            e.duration = Duration::from_micros(micros);
            assert_eq!(json(&e).1["duration_ms"], expected, "{micros}");
        }
    }

    #[test]
    fn text_line_has_the_essentials() {
        let mut buffer = Vec::new();
        entry().write_text(&mut buffer, UNIX_EPOCH);
        let line = String::from_utf8(buffer).unwrap();
        assert!(
            line.starts_with("1970-01-01T00:00:00.000Z 203.0.113.7 \"GET /api/\\\"x\\\"\" 200 12 1.5ms id=req-1"),
            "{line}"
        );
        assert!(line.contains(" trace=4bf92f3577b34da6a3ce929d0e0e4736"));
        assert!(line.contains(" route=/api/*"));
        assert!(line.contains(" backend=10.0.0.1:8080"));
    }

    #[test]
    fn unknown_client_and_padded_errors() {
        let error = " HTTPStatus context: missing header ";
        let mut e = entry();
        e.client = None;
        e.error = Some(&error);

        let (_, value) = json(&e);
        assert!(value.get("client").is_none());
        assert_eq!(value["error"], "HTTPStatus context: missing header");

        let mut buffer = Vec::new();
        e.write_text(&mut buffer, UNIX_EPOCH);
        let line = String::from_utf8(buffer).unwrap();
        assert!(line.starts_with("1970-01-01T00:00:00.000Z - \"GET "), "{line}");
        assert!(line.contains(" error=\"HTTPStatus context: missing header\""), "{line}");
    }

    #[test]
    fn hex_is_zero_padded() {
        let mut buffer = Vec::new();
        write_hex(&mut buffer, 0xabc, 8);
        assert_eq!(buffer, b"00000abc");
    }

    #[test]
    fn writer_flushes_partial_buffers_and_on_stop() {
        #[derive(Clone, Default)]
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let sink = Sink::default();
        let shards: Arc<[Shard]> = (0..2).map(|_| Mutex::new(Vec::new())).collect();
        let (sender, receiver) = mpsc::sync_channel(4);

        shards[1].lock().unwrap().extend_from_slice(b"partial\n");
        sender.send(Message::Lines(b"full\n".to_vec())).unwrap();
        sender.send(Message::Stop).unwrap();

        let writer_shards = Arc::clone(&shards);
        let writer_sink = sink.clone();
        std::thread::spawn(move || AccessLog::run_writer(writer_sink, receiver, &writer_shards))
            .join()
            .unwrap();

        assert_eq!(sink.0.lock().unwrap().as_slice(), b"full\npartial\n");
    }
}
