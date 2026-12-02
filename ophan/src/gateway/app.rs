//! The HTTP application of a gateway: the pingora proxy, with the listener's read timeout and
//! request head deadline applied before the first byte of a request is read.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use arc_swap::ArcSwap;
use async_trait::async_trait;
use pingora::apps::{HttpServerApp, HttpServerOptions, ReusedHttpStream};
use pingora::protocols::http::ServerSession;
use pingora::protocols::http::v2::server::H2Options;
use pingora::proxy::HttpProxy;
use pingora::server::ShutdownWatch;

use super::OphanGateway;
use crate::state::AppContext;

/// Longest time the shutdown waits for new connections to deliver their first request head.
const FIRST_HEAD_GRACE: Duration = Duration::from_secs(2);

tokio::task_local! {
    static HEAD_RECEIVED: Arc<PendingHead>;
}

/// Marks the request head of the current HTTP/1 session as received, which ends its deadline.
pub fn head_received() {
    let _ = HEAD_RECEIVED.try_with(|pending| pending.receive());
}

/// A session waiting for its request head. On a new connection it is counted in `waiting`
/// until the head arrives or the session ends.
struct PendingHead {
    received: AtomicBool,
    waiting: Option<Arc<AtomicUsize>>,
}

impl PendingHead {
    fn new(waiting: Option<Arc<AtomicUsize>>) -> Self {
        if let Some(waiting) = &waiting {
            waiting.fetch_add(1, Ordering::AcqRel);
        }
        Self { received: AtomicBool::new(false), waiting }
    }

    fn receive(&self) {
        if !self.received.swap(true, Ordering::AcqRel)
            && let Some(waiting) = &self.waiting
        {
            waiting.fetch_sub(1, Ordering::AcqRel);
        }
    }

    fn is_received(&self) -> bool {
        self.received.load(Ordering::Acquire)
    }
}

impl Drop for PendingHead {
    fn drop(&mut self) {
        self.receive();
    }
}

pub struct GatewayApp {
    proxy: Arc<HttpProxy<OphanGateway>>,
    context: Arc<ArcSwap<AppContext>>,
    /// New connections whose first request head has not arrived yet.
    first_heads: Arc<AtomicUsize>,
}

impl GatewayApp {
    pub fn new(proxy: HttpProxy<OphanGateway>, context: Arc<ArcSwap<AppContext>>) -> Self {
        Self {
            proxy: Arc::new(proxy),
            context,
            first_heads: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Time a session has to deliver its request head: the listener's header timeout, plus the
    /// keep-alive time a reused connection may wait before the next request starts.
    ///
    /// On a new connection the first read waits for the listener's idle timeout instead of
    /// pingora's keep-alive default.
    fn head_deadline(session: &mut ServerSession, context: &AppContext) -> Option<(Duration, bool)> {
        if session.is_http2() {
            return None;
        }

        let listener = context.listeners.lookup(session.server_addr());

        let previous = session.take_connection_user_context();
        let reused = previous.is_some();
        session.set_connection_user_context(previous);

        if reused {
            let waiting = session.get_keepalive().map_or(Duration::ZERO, Duration::from_secs);
            return Some((listener.header_timeout + waiting, true));
        }

        session.set_keepalive(None);
        if let Some(idle) = listener.idle {
            session.set_read_timeout(Some(idle));
        }

        Some((listener.header_timeout, false))
    }
}

/// Marks a downstream connection that already served a request.
pub struct ReusedConnection;

#[async_trait]
impl HttpServerApp for GatewayApp {
    async fn process_new_http(
        self: &Arc<Self>,
        mut session: ServerSession,
        shutdown: &ShutdownWatch,
    ) -> Option<ReusedHttpStream> {
        let Some((deadline, reused)) = Self::head_deadline(&mut session, &self.context.load()) else {
            return self.proxy.process_new_http(session, shutdown).await;
        };

        let pending = Arc::new(PendingHead::new((!reused).then(|| Arc::clone(&self.first_heads))));
        let request = HEAD_RECEIVED.scope(Arc::clone(&pending), self.proxy.process_new_http(session, shutdown));
        tokio::pin!(request);

        let expired = tokio::time::sleep(deadline);
        tokio::pin!(expired);

        tokio::select! {
            biased;
            reused = &mut request => reused,
            () = &mut expired => {
                if pending.is_received() {
                    request.await
                } else {
                    tracing::debug!("request head not received within {deadline:?}, closing the connection");
                    None
                }
            },
        }
    }

    fn h2_options(&self) -> Option<H2Options> {
        self.proxy.h2_options()
    }

    fn server_options(&self) -> Option<&HttpServerOptions> {
        self.proxy.server_options()
    }

    /// Lets connections accepted right before the listeners closed deliver their request, since
    /// pingora drops the sessions still waiting for a head once its cleanup ran.
    async fn http_cleanup(&self) {
        let started = Instant::now();
        while self.first_heads.load(Ordering::Acquire) > 0 && started.elapsed() < FIRST_HEAD_GRACE {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        self.proxy.http_cleanup().await;
    }
}
