pub mod admin;
pub mod balancer;
pub mod cli;
pub mod clock;
pub mod config;
pub mod gateway;
pub mod housekeeping;
pub mod lifecycle;
pub mod logging;
pub mod metrics;
pub mod middlewares;
pub mod observability;
pub mod routing;
pub mod state;
pub mod sys;

use ahash::AHashMap;
use arc_swap::ArcSwap;
use flatkit::str::ImmerStr;
use pingora::proxy::HttpProxy;
use pingora::server::{
    RunArgs, Server,
    configuration::{Opt, ServerConf},
};
use pingora::services::background::background_service;
use pingora::services::listening::Service;
use tracing_log::LogTracer;

use std::sync::Arc;
use std::time::Duration;

use crate::admin::AdminApp;
use crate::config::{GatewayConfig, ListenerAddress, NetworkProtocol, OphanConfig, SecurityConfig, load_config};
use crate::gateway::OphanGateway;
use crate::gateway::app::GatewayApp;
use crate::gateway::listener::ListenerGuard;
use crate::housekeeping::{ConfigWatcher, Housekeeping, WatchedGateway};
use crate::logging::Logger;
use crate::metrics::UpstreamCollector;
use crate::observability::otlp::OtlpExporter;
use crate::state::{AppContext, AppState};
use crate::sys::error::ExitCode;
use pingora::apps::HttpServerOptions;
use pingora::listeners::TcpSocketOptions;
use pingora::protocols::TcpKeepalive;

pub fn bootstrap(pid_file: Option<String>) -> Result<(), ExitCode> {
    #[cfg(feature = "upgrade")]
    sys::upgrade::Upgrade::record_binary();

    LogTracer::builder().with_max_level(tracing_log::log::LevelFilter::Warn).init().map_err(|e| {
        eprintln!("failed to initialize log tracer: {e}");
        ExitCode::Software
    })?;

    let config = load_config().map_err(|e| {
        eprintln!("Error parsing config: {e:#}");
        ExitCode::Config
    })?;

    let _logger = Logger::init(&config.master.log)?;

    #[cfg(unix)]
    sys::open_files::apply(config.master.max_open_files);

    server_run(config, pid_file).map_err(|e| {
        eprintln!("Error: {e:#}");
        ExitCode::Config
    })
}

const GRACEFUL_SHUTDOWN_TIMEOUT_SECS: u64 = 5;

// Per-worker upstream connection budget times a safety factor. The pingora
// upstream keepalive pool is global to the process, and with `work_stealing:
// false` each worker owns its connections, so capacity must scale with the
// worker count rather than stay fixed: 256 idle upstreams per worker absorbs a
// typical keep-alive fan-out (8 workers -> 2048 upstreams), while the 512
// floor keeps small/dev deployments (1-2 workers, many upstreams) from
// starving the pool.
fn upstream_keepalive_pool_size(workers: usize) -> usize {
    usize::max(512, workers.saturating_mul(256))
}
const MAX_UPSTREAM_RETRIES: usize = 3;

/// Requests served on one downstream HTTP/1 connection before it is recycled.
const KEEPALIVE_REQUEST_LIMIT: u32 = 10_000;
const H2_IDLE_TIMEOUT: Duration = Duration::from_secs(120);

/// Fails when the address of a listener is already taken by another process. A Unix socket
/// that accepts a connection is in use; one that refuses it was left behind and is replaced
/// when the listener binds.
fn ensure_listeners_bindable(config: &OphanConfig) -> Result<(), String> {
    for gateway in config.gateways.values() {
        for listener in &gateway.listeners {
            match &listener.address {
                ListenerAddress::Tcp(addr) => {
                    std::net::TcpListener::bind(addr)
                        .map_err(|e| format!("listener '{}' cannot listen on {addr}: {e}", listener.name))?;
                },
                #[cfg(unix)]
                ListenerAddress::Uds(path) => {
                    if std::os::unix::net::UnixStream::connect(path).is_ok() {
                        return Err(format!(
                            "listener '{}' cannot listen on unix:{path}: another process is listening on it",
                            listener.name
                        ));
                    }
                },
            }
        }
    }
    Ok(())
}

/// Upgrade socket, whether this process takes over from a running one, and the PID file
/// path (`None` in builds without zero-downtime upgrade).
#[cfg(feature = "upgrade")]
fn upgrade_setup(pid_file: Option<String>) -> Result<(String, bool, Option<std::path::PathBuf>), String> {
    use crate::sys::pid::effective_pid_path;
    use crate::sys::upgrade::Upgrade;

    let pid_path = effective_pid_path(pid_file.as_deref(), Some(config::get_config_path()));
    let run_dir = pid_path.parent().filter(|p| !p.as_os_str().is_empty()).map(std::path::Path::to_path_buf);
    if let Some(ref dir) = run_dir {
        std::fs::create_dir_all(dir).map_err(|e| format!("failed to create pid directory '{}': {e}", dir.display()))?;
    }

    let upgrade_sock = Upgrade::socket_path(run_dir.unwrap_or_else(|| std::path::PathBuf::from(".")))?;
    Ok((
        upgrade_sock.to_string_lossy().into_owned(),
        Upgrade::is_child(),
        Some(pid_path),
    ))
}

#[cfg(not(feature = "upgrade"))]
fn upgrade_setup(_pid_file: Option<String>) -> Result<(String, bool, Option<std::path::PathBuf>), String> {
    Ok((String::new(), false, None))
}

fn server_run(config: OphanConfig, pid_file: Option<String>) -> Result<(), String> {
    let (upgrade_sock, is_upgrade_child, _pid_path) = upgrade_setup(pid_file)?;

    if !is_upgrade_child {
        ensure_listeners_bindable(&config)?;
    }

    let opt = Opt { upgrade: is_upgrade_child, ..Default::default() };

    let mut server = Server::new_with_opt_and_conf(
        opt,
        ServerConf {
            version: 1,
            daemon: false,
            pid_file: String::with_capacity(0),
            error_log: None,
            user: config.master.user.clone(),
            upgrade_sock,
            // `false`: per-worker threads each get their own runtime and only
            // poll their own task queues — zero cross-thread contention and
            // better cache locality, at the cost of losing steal-driven load
            // balancing. Acceptable for an edge gateway where work units are
            // uniform HTTP requests.
            work_stealing: false,
            threads: config.master.workers,
            grace_period_seconds: Some(config.master.shutdown.timeout.as_secs_f64().ceil() as u64),
            graceful_shutdown_timeout_seconds: Some(GRACEFUL_SHUTDOWN_TIMEOUT_SECS),
            upstream_keepalive_pool_size: upstream_keepalive_pool_size(config.master.workers),
            max_retries: MAX_UPSTREAM_RETRIES,
            ..Default::default()
        },
    );

    // In upgrade mode bootstrap waits for the listening sockets of the running process;
    // the PID file is only taken over once that succeeded.
    server.bootstrap();

    #[cfg(feature = "upgrade")]
    let _pid_guard = match _pid_path {
        Some(path) => Some(crate::sys::pid::PidGuard::create(path)?),
        None => None,
    };

    let otlp = config
        .master
        .tracing
        .otlp
        .as_ref()
        .and_then(|otlp| OtlpExporter::install(otlp, &config.master.name));

    // Build all gateway contexts and create the shared ArcSwap map
    let mut gateway_ctxs = AHashMap::with_capacity(config.gateways.len());
    for (name, gateway) in &config.gateways {
        let ctx = AppContext::build(gateway, None)?;
        gateway_ctxs.insert(name.clone(), Arc::new(ArcSwap::from_pointee(ctx)));
    }

    let app_state = Arc::new(AppState::new(config, gateway_ctxs));
    app_state.xdp.apply(&app_state.config.load());

    // Create services, each with its own ArcSwap reference
    {
        let config_guard = app_state.config.load();
        let mut watched = Vec::with_capacity(config_guard.gateways.len());

        for (name, gateway) in &config_guard.gateways {
            let ctx_swap = Arc::clone(app_state.gateways.get(name).unwrap());
            let conf = Arc::clone(&server.configuration);
            let app_gateway = OphanGateway::new(Arc::clone(&ctx_swap), gateway, config_guard.master.tracing.propagation);
            let guard = Arc::new(ListenerGuard::new(Arc::clone(&ctx_swap)));

            watched.push(WatchedGateway::new(
                name.as_str(),
                ctx_swap,
                app_gateway.pipeline.rate_limiter_store(),
            ));

            server.add_service(gateway_service(name.clone(), gateway, app_gateway, conf, guard));
        }

        let upstreams = UpstreamCollector::new(watched.iter().map(|g| (g.name.clone(), Arc::clone(&g.context))).collect())
            .and_then(|collector| prometheus::register(Box::new(collector)));
        if let Err(e) = upstreams {
            tracing::error!("failed to register upstream metrics: {e}");
        }

        server.add_service(background_service("housekeeping", Housekeeping::new(watched)));
        server.add_service(background_service(
            "config-watcher",
            ConfigWatcher::new(Arc::clone(&app_state)),
        ));

        if let Some(otlp) = otlp {
            server.add_service(background_service("otlp-exporter", otlp));
        }

        if let Some(admin) = &config_guard.master.admin {
            server.add_service(AdminApp::service(admin));
        }
    }

    #[cfg(all(unix, feature = "upgrade"))]
    if is_upgrade_child {
        sys::systemd::Systemd::took_over();
    } else {
        sys::systemd::Systemd::ready();
    }

    lifecycle::mark_started();

    server.run(RunArgs {
        #[cfg(unix)] // Shutdown signal only available on unix systems
        shutdown_signal: Box::new(sys::ShutdownWatch { state: app_state.clone() }),
    });

    Ok(())
}

type GatewayService = Service<GatewayApp>;

fn gateway_service(
    name: ImmerStr,
    config: &GatewayConfig,
    app_gateway: OphanGateway,
    conf: Arc<ServerConf>,
    guard: Arc<ListenerGuard>,
) -> GatewayService {
    let context = Arc::clone(&app_gateway.app_context);
    let mut proxy = HttpProxy::new(app_gateway, conf);
    proxy.handle_init_modules();

    let h2c = config
        .listeners
        .iter()
        .any(|l| l.security == SecurityConfig::Plaintext && l.protocols.iter().any(NetworkProtocol::is_http2));

    let mut server_options = HttpServerOptions::default();
    server_options.h2c = h2c;
    server_options.keepalive_request_limit = Some(KEEPALIVE_REQUEST_LIMIT);
    server_options.h2_idle_timeout = Some(H2_IDLE_TIMEOUT);
    proxy.server_options = Some(server_options);

    let mut proxy_service = Service::new(name.to_string(), GatewayApp::new(proxy, context));

    proxy_service.endpoints().set_pre_tls_callback(guard);

    for listener in &config.listeners {
        let (l4, tls) = match &listener.address {
            ListenerAddress::Tcp(addr) => {
                use pingora::listeners::ServerAddress;
                let address = addr.to_string();

                if cfg!(debug_assertions) {
                    println!("[{}] listen {}", name, address)
                }

                // Bare-metal tuning. These options are applied pre-bind on the
                // listening socket only (pingora `apply_tcp_socket_options`);
                // they never touch the zero-downtime upgrade path, which
                // handovers the existing fds (`from_raw_fd` skips bind and all
                // of these options entirely).
                let mut options = TcpSocketOptions::default();
                options.tcp_keepalive = Some(TcpKeepalive {
                    idle: Duration::from_secs(60),
                    interval: Duration::from_secs(10),
                    count: 3,
                    #[cfg(target_os = "linux")]
                    user_timeout: Duration::from_secs(0),
                });

                // TCP Fast Open: lets an accept-bearing SYN carry request data,
                // saving one RTT per connection. 256 is a modest TFO backlog,
                // enforced per-socket by the kernel (tcp_fastopen sysctl must
                // allow the server side via e.g. 0x1).
                options.tcp_fastopen = Some(256);

                // Don't touch SO_SNDBUF/SO_RCVBUF: the kernel auto-tunes them
                // (~2 MiB max, doubled by the TCP window-scaling swing) and
                // forcing a value disables the dynamic swing. Only set these
                // (e.g. 4 MiB) for known high-bandwidth*high-RTT links or FFT
                // proxies where autotuning is measurably behind.
                options.tcp_snd_buf = None;
                options.tcp_recv_buf = None;

                // Leave IPV6_V6ONLY as the OS default (`[::]` bindings stay
                // dual-stack on Linux); set explicitly only if the config ever
                // distinguishes v4-only from v6-only wildcard listeners.
                options.ipv6_only = None;

                (ServerAddress::Tcp(address, Some(options)), listener.security.clone().into())
            },

            // In unix domain sockets not support tls
            #[cfg(unix)]
            ListenerAddress::Uds(addr) => {
                use pingora::listeners::ServerAddress;
                if cfg!(debug_assertions) {
                    println!("[{}] listen {}", name, addr)
                }

                use std::os::unix::fs::PermissionsExt;
                let permissions = listener.permissions.map(std::fs::Permissions::from_mode);

                (ServerAddress::Uds(addr.clone(), permissions), None)
            },
        };

        proxy_service.endpoints().add_endpoint(l4, tls);
    }

    proxy_service
}
