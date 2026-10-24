use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use ophan_sec::l4::{XdpError, XdpFirewall, XdpPortRules};

use crate::config::OphanConfig;

/// Port rules per network interface.
type XdpPlan = BTreeMap<String, Vec<XdpPortRules>>;

/// While the previous process hands the listeners over it may still hold the interface.
const BUSY_RETRIES: u32 = 20;
const BUSY_RETRY_DELAY: Duration = Duration::from_millis(50);

/// XDP programs attached for the listener firewalls (`firewall { iface = ... }`).
///
/// They only drop early what the listener firewall would reject: the firewall keeps
/// running in software, so an interface where XDP cannot be attached stays protected.
#[derive(Default)]
pub struct XdpFirewalls {
    attached: Mutex<Attached>,
}

#[derive(Default)]
struct Attached {
    plan: XdpPlan,
    firewalls: Vec<XdpFirewall>,
}

impl XdpFirewalls {
    /// Attaches the program to every interface the configuration names. Nothing changes
    /// when the rules are the same as the ones attached.
    pub fn apply(&self, config: &OphanConfig) {
        let plan = xdp_plan(config);
        let mut attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);

        if attached.plan == plan {
            return;
        }

        attached.firewalls.clear();

        if !plan.is_empty() {
            raise_memlock_limit();
        }

        for (iface, rules) in &plan {
            match attach(iface, rules) {
                Ok(firewall) => {
                    tracing::info!("XDP firewall attached to {iface} ({} mode)", firewall.mode().as_str());
                    attached.firewalls.push(firewall);
                },
                // Reported as a configuration warning.
                Err(XdpError::Unsupported(_)) => {},
                Err(e) => {
                    tracing::warn!("XDP firewall not attached to {iface}: {e}; the listener firewall keeps running in software");
                },
            }
        }

        attached.plan = plan;
    }

    /// Detaches every program, before the process stops or hands its listeners over.
    pub fn detach(&self) {
        let mut attached = self.attached.lock().unwrap_or_else(PoisonError::into_inner);
        attached.firewalls.clear();
        attached.plan.clear();
    }
}

fn attach(iface: &str, rules: &[XdpPortRules]) -> Result<XdpFirewall, XdpError> {
    let mut retries = 0;
    loop {
        match XdpFirewall::attach(iface, rules) {
            Err(XdpError::Busy(_)) if retries < BUSY_RETRIES => {
                retries += 1;
                std::thread::sleep(BUSY_RETRY_DELAY);
            },
            result => return result,
        }
    }
}

fn xdp_plan(config: &OphanConfig) -> XdpPlan {
    let mut plan = XdpPlan::new();

    for xdp in config.listeners.iter().filter_map(|l| l.xdp.as_deref()) {
        for iface in &xdp.ifaces {
            let rules = plan.entry(iface.to_string()).or_default();
            if !rules.iter().any(|r| r.port == xdp.rules.port) {
                rules.push(xdp.rules.clone());
            }
        }
    }

    plan
}

/// Kernels before 5.11 charge BPF maps to `RLIMIT_MEMLOCK`.
#[cfg(target_os = "linux")]
fn raise_memlock_limit() {
    use nix::sys::resource::{RLIM_INFINITY, Resource, setrlimit};

    if let Err(e) = setrlimit(Resource::RLIMIT_MEMLOCK, RLIM_INFINITY, RLIM_INFINITY) {
        tracing::debug!("could not raise RLIMIT_MEMLOCK: {e}");
    }
}

#[cfg(not(target_os = "linux"))]
fn raise_memlock_limit() {}
