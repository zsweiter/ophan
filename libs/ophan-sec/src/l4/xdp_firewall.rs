use flatkit::net::IpNet;

/// Firewall rules of one listener port, as the XDP program enforces them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpPortRules {
    pub port: u16,
    pub allow: Box<[IpNet]>,
    pub deny: Box<[IpNet]>,
}

#[derive(Debug)]
pub enum XdpError {
    /// XDP cannot run in this build or on this platform.
    Unsupported(&'static str),
    /// Another XDP program holds the interface, e.g. the previous process during an upgrade.
    Busy(String),
    Failed(String),
}

impl std::fmt::Display for XdpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unsupported(reason) => f.write_str(reason),
            Self::Busy(message) | Self::Failed(message) => f.write_str(message),
        }
    }
}

/// How the program runs on the interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAttachMode {
    /// In the network driver.
    Native,
    /// In the kernel network stack, for drivers without XDP support.
    Generic,
}

impl XdpAttachMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Native => "native",
            Self::Generic => "generic",
        }
    }
}

/// Listener firewall rules enforced in the kernel on one network interface.
///
/// A port with `allow` networks drops every other source; `deny` networks are dropped on
/// their port. The program is detached when the value is dropped.
#[derive(Debug)]
pub struct XdpFirewall {
    iface: String,
    mode: XdpAttachMode,
    #[cfg(all(target_os = "linux", feature = "xdp"))]
    backend: super::ingres_filter::xdp::XdpBackend,
}

impl XdpFirewall {
    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn mode(&self) -> XdpAttachMode {
        self.mode
    }

    #[cfg(not(target_os = "linux"))]
    pub fn attach(_iface: &str, _rules: &[XdpPortRules]) -> Result<Self, XdpError> {
        Err(XdpError::Unsupported("XDP is only available on Linux"))
    }

    #[cfg(all(target_os = "linux", not(feature = "xdp")))]
    pub fn attach(_iface: &str, _rules: &[XdpPortRules]) -> Result<Self, XdpError> {
        Err(XdpError::Unsupported(
            "this build has no XDP support (compiled without the `xdp` feature)",
        ))
    }

    /// Loads the program with the rules and attaches it to `iface`, in the driver when it
    /// supports XDP and in the kernel network stack otherwise.
    #[cfg(all(target_os = "linux", feature = "xdp"))]
    pub fn attach(iface: &str, rules: &[XdpPortRules]) -> Result<Self, XdpError> {
        use super::ingres_filter::xdp::XdpBackend;
        use aya::programs::XdpMode;

        let mut backend = XdpBackend::new("xdp_ingress").map_err(XdpError::Failed)?;
        load_rules(&mut backend, rules).map_err(XdpError::Failed)?;

        let mode = match backend.attach(iface, XdpMode::Driver) {
            Ok(()) => XdpAttachMode::Native,
            Err(e) if e.busy => return Err(XdpError::Busy(e.message)),
            Err(_) => match backend.attach(iface, XdpMode::Skb) {
                Ok(()) => XdpAttachMode::Generic,
                Err(e) if e.busy => return Err(XdpError::Busy(e.message)),
                Err(e) => return Err(XdpError::Failed(e.message)),
            },
        };

        Ok(Self { iface: iface.to_string(), mode, backend })
    }
}

#[cfg(all(target_os = "linux", feature = "xdp"))]
fn load_rules(backend: &mut super::ingres_filter::xdp::XdpBackend, rules: &[XdpPortRules]) -> Result<(), String> {
    use super::ingres_filter::IngressBackend;

    for rule in rules {
        backend.set_port_policy(rule.port, !rule.allow.is_empty())?;

        // Longest prefix wins in the kernel; a deny with the same prefix as an allow is
        // written last so it replaces it.
        for net in &rule.allow {
            backend.allow_on(net.clone(), rule.port)?;
        }
        for net in &rule.deny {
            backend.deny_on(net.clone(), rule.port)?;
        }
    }

    Ok(())
}

#[cfg(all(target_os = "linux", feature = "xdp"))]
impl Drop for XdpFirewall {
    fn drop(&mut self) {
        let _ = self.backend.detach();
    }
}
