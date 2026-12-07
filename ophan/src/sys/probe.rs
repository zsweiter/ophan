//! `ophan --probe`: asks the admin listener of a running instance for a health probe, for
//! container health checks that have no HTTP client at hand.

use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::PathBuf;
use std::time::Duration;

use crate::admin::Probe;
use crate::config::{AdminConfig, ListenerAddress};

/// Time to connect, and then to send the request and read the answer. Below the usual
/// 3 second timeout of a health check.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

const MAX_STATUS_LINE: usize = 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Address {
    Tcp(SocketAddr),
    #[cfg(unix)]
    Uds(PathBuf),
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            #[cfg(unix)]
            Self::Uds(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// Where a probe of the admin listener is asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeTarget {
    probe: Probe,
    address: Address,
    path: String,
}

impl ProbeTarget {
    /// The probe on the admin listener of `admin`; an unspecified bind address is reached on
    /// the loopback of the same family.
    pub fn new(admin: Option<&AdminConfig>, probe: Probe) -> Result<Self, String> {
        let admin = admin.ok_or("the master block has no admin listener")?;
        let health = admin.health.as_deref().ok_or("the admin listener has health = false")?;

        let address = match &admin.listen {
            ListenerAddress::Tcp(addr) => Address::Tcp(Self::reachable(*addr)),
            #[cfg(unix)]
            ListenerAddress::Uds(path) => Address::Uds(PathBuf::from(path)),
        };

        Ok(Self {
            probe,
            address,
            path: AdminConfig::probe_path(health, probe.suffix()),
        })
    }

    fn reachable(addr: SocketAddr) -> SocketAddr {
        match addr.ip() {
            IpAddr::V4(ip) if ip.is_unspecified() => SocketAddr::new(Ipv4Addr::LOCALHOST.into(), addr.port()),
            IpAddr::V6(ip) if ip.is_unspecified() => SocketAddr::new(Ipv6Addr::LOCALHOST.into(), addr.port()),
            _ => addr,
        }
    }

    /// Asks the probe and returns the status of the answer.
    pub fn check(&self, timeout: Duration) -> io::Result<u16> {
        let request = format!(
            "GET {} HTTP/1.1\r\nHost: localhost\r\nUser-Agent: ophan-probe\r\nConnection: close\r\n\r\n",
            self.path
        );

        match &self.address {
            Address::Tcp(addr) => {
                let stream = TcpStream::connect_timeout(addr, timeout)?;
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                Self::exchange(stream, &request)
            },
            #[cfg(unix)]
            Address::Uds(path) => {
                let stream = UnixStream::connect(path)?;
                stream.set_read_timeout(Some(timeout))?;
                stream.set_write_timeout(Some(timeout))?;
                Self::exchange(stream, &request)
            },
        }
    }

    fn exchange(mut stream: impl Read + Write, request: &str) -> io::Result<u16> {
        stream.write_all(request.as_bytes())?;

        let mut head = Vec::with_capacity(128);
        let mut chunk = [0u8; 128];
        while !head.contains(&b'\n') && head.len() < MAX_STATUS_LINE {
            let read = stream.read(&mut chunk)?;
            if read == 0 {
                break;
            }
            head.extend_from_slice(&chunk[..read]);
        }

        status_of(&head).ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "not an HTTP response"))
    }

    /// Asks the probe and reports a failure on stderr. True when it passes.
    pub fn passes(&self, timeout: Duration) -> bool {
        let name = format!("{:?}", self.probe).to_lowercase();
        match self.check(timeout) {
            Ok(status) if (200..300).contains(&status) => true,
            Ok(status) => {
                eprintln!("{name} probe: {status} from {}{}", self.address, self.path);
                false
            },
            Err(e) => {
                eprintln!("{name} probe: {}{}: {e}", self.address, self.path);
                false
            },
        }
    }
}

/// Status code of an HTTP/1.x status line.
fn status_of(head: &[u8]) -> Option<u16> {
    let line = head.split(|&b| b == b'\n').next()?;
    let line = line.strip_suffix(b"\r").unwrap_or(line);
    let mut parts = line.split(|&b| b == b' ');
    if !parts.next()?.starts_with(b"HTTP/1.") {
        return None;
    }

    let code = parts.next()?;
    if code.len() != 3 {
        return None;
    }
    std::str::from_utf8(code).ok()?.parse().ok()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::net::TcpListener;

    use super::*;

    fn admin(listen: &str, health: Option<&str>) -> AdminConfig {
        AdminConfig {
            listen: listen.parse().unwrap(),
            metrics: Some("/metrics".into()),
            health: health.map(str::to_string),
        }
    }

    #[test]
    fn unspecified_binds_are_reached_on_the_loopback() {
        let target = ProbeTarget::new(Some(&admin("0.0.0.0:9090", Some("/"))), Probe::Ready).unwrap();
        assert_eq!(target.address, Address::Tcp("127.0.0.1:9090".parse().unwrap()));
        assert_eq!(target.path, "/readyz");

        let target = ProbeTarget::new(Some(&admin("[::]:9090", Some("/"))), Probe::Live).unwrap();
        assert_eq!(target.address, Address::Tcp("[::1]:9090".parse().unwrap()));

        let target = ProbeTarget::new(Some(&admin("10.0.0.5:9090", Some("/"))), Probe::Live).unwrap();
        assert_eq!(target.address, Address::Tcp("10.0.0.5:9090".parse().unwrap()));
    }

    #[test]
    fn probes_follow_the_health_prefix() {
        let target = ProbeTarget::new(Some(&admin("127.0.0.1:9090", Some("/probes"))), Probe::Startup).unwrap();
        assert_eq!(target.path, "/probes/startupz");
    }

    #[cfg(unix)]
    #[test]
    fn unix_sockets_are_probed_on_their_path() {
        let target = ProbeTarget::new(Some(&admin("unix:/run/ophan/admin.sock", Some("/"))), Probe::Ready).unwrap();
        assert_eq!(target.address, Address::Uds(PathBuf::from("/run/ophan/admin.sock")));
    }

    #[test]
    fn needs_an_admin_listener_with_health() {
        assert!(ProbeTarget::new(None, Probe::Ready).is_err());
        assert!(ProbeTarget::new(Some(&admin("127.0.0.1:9090", None)), Probe::Ready).is_err());
    }

    #[test]
    fn reads_the_status_line() {
        assert_eq!(status_of(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n"), Some(200));
        assert_eq!(status_of(b"HTTP/1.0 503 Service Unavailable\r\n"), Some(503));
        assert_eq!(status_of(b"HTTP/1.1 204\r\n"), Some(204));
        assert_eq!(status_of(b"SSH-2.0-OpenSSH\r\n"), None);
        assert_eq!(status_of(b"HTTP/1.1 20"), None);
        assert_eq!(status_of(b""), None);
    }

    struct Peer {
        answer: Cursor<&'static [u8]>,
        received: Vec<u8>,
    }

    impl Read for Peer {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.answer.read(buf)
        }
    }

    impl Write for Peer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.received.write(buf)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn exchange_sends_the_request_and_reads_the_status() {
        let mut peer = Peer {
            answer: Cursor::new(b"HTTP/1.1 503 Service Unavailable\r\n\r\nunavailable\n"),
            received: Vec::new(),
        };
        assert_eq!(ProbeTarget::exchange(&mut peer, "GET /readyz HTTP/1.1\r\n\r\n").unwrap(), 503);
        assert_eq!(peer.received, b"GET /readyz HTTP/1.1\r\n\r\n");

        let mut silent = Peer { answer: Cursor::new(b""), received: Vec::new() };
        assert!(ProbeTarget::exchange(&mut silent, "GET / HTTP/1.1\r\n\r\n").is_err());
    }

    #[test]
    fn a_closed_port_does_not_pass() {
        let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let target = ProbeTarget::new(Some(&admin(&format!("127.0.0.1:{port}"), Some("/"))), Probe::Live).unwrap();
        assert!(!target.passes(Duration::from_millis(500)));
    }
}
