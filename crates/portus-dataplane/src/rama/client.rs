//! The upstream HTTP client: our own connector over Rama's TCP and TLS
//! connectors and its HTTP/1 and HTTP/2 client connections.
//!
//! One request does exactly this: take the [`UpstreamTarget`] the proxy
//! resolved, take an idle connection for that target from the target's shard
//! (or dial and handshake one), send, and return the connection when the
//! response body has been consumed. There is no adapter chain, no
//! per-request extension and no global pool lock. A connection
//! verified under one BackendTLSPolicy never serves another because the TLS
//! fingerprint is part of the shard key, and the HTTP version is pinned per
//! target (TLS ALPN included) so an HTTP/1 route never lands on an h2
//! connection.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dashmap::DashMap;
use log::debug;
use prometheus::{IntCounter, IntCounterVec, Opts};
use rama::error::BoxError;
use rama::extensions::ExtensionsRef;
use rama::http::core::client::conn::{http1, http2};
use rama::http::io::upgrade::OnUpgrade;
use rama::http::layer::version_adapter::adapt_request_version;
use rama::http::body::{Frame, SizeHint};
use rama::http::{Body, Request, Response, StreamingBody, Version};
use rama::net::address::HostWithPort;
use rama::net::client::{ConnectRequest, ConnectorService, EstablishedClientConnection};
use rama::net::http::TargetHttpVersion;
use rama::net::Protocol;
use rama::rt::Executor;
use rama::tcp::client::service::TcpConnector;
use rama::tcp::client::TcpStreamConnector;
use rama::tcp::TcpStream;
use rama::tls::client::TlsClientConfig;
use rama::tls::rustls::client::TlsConnector;

use portus_dataplane_core::h2::{UPSTREAM_H2_CONNECTION_WINDOW, UPSTREAM_H2_STREAM_WINDOW};

/// Idle HTTP/1 upstream connections kept per pod across all targets. At 64 KiB of read buffer each this is 64 MiB
/// worst case, and a full budget evicts the oldest idle connection rather
/// than dropping a live one.
const MAX_IDLE_TOTAL: usize = 1024;
/// Idle HTTP/1 connections kept per target.
const MAX_IDLE_PER_TARGET: usize = 256;
const IDLE_TIMEOUT: Duration = Duration::from_secs(15);
/// hyper grows the HTTP/1 read buffer to 400 KiB per connection; 64 KiB is
/// plenty for a response head and keeps 256 idle connections at 16 MiB.
/// 128 and 256 KiB were measured 2026-10-06: +3 % and +6 % on 1 MiB bodies
/// for about +95 and +200 MiB per pod, because an idle connection keeps the
/// buffer it grew while carrying a large body.
const H1_CLIENT_MAX_BUF: usize = 64 * 1024;
/// Streams a gRPC or h2c backend may have in flight on one connection.
const H2_MAX_CONCURRENT_STREAMS: u32 = 200;
const H2_KEEPALIVE: Duration = Duration::from_secs(30);
/// Multiplexed connections per HTTP/2 target. One connection serialises
/// every stream through one socket and one driver task; a small set spreads
/// the load the way a pool of HTTP/1 connections does.
const H2_CONNS_PER_TARGET: usize = 32;
/// How often idle connections nobody asks for any more are evicted, so a
/// target that stopped receiving traffic does not hold the pod's idle budget.
const SWEEP_INTERVAL: Duration = Duration::from_secs(5);

/// Where a request goes and under what identity, set by the proxy service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UpstreamTarget {
    pub addr: SocketAddr,
    pub tls: bool,
    /// Fingerprint of the TLS verification parameters and client identity;
    /// zero for plaintext.
    pub tls_key: u64,
    /// The backend speaks HTTP/2 (gRPC, h2c): one multiplexed connection.
    pub h2: bool,
}

/// Dials upstreams with TCP_NODELAY. Rama's
/// default connector leaves Nagle on, which stalls request/response bodies
/// written in two segments behind delayed ACKs.
#[derive(Debug, Clone, Default)]
struct NoDelayConnector;

impl TcpStreamConnector for NoDelayConnector {
    type Error = std::io::Error;

    async fn connect(&self, addr: SocketAddr) -> Result<TcpStream, Self::Error> {
        let stream = tokio::net::TcpStream::connect(addr).await?;
        stream.set_nodelay(true)?;
        Ok(stream.into())
    }
}

enum Sender {
    H1(tokio::sync::Mutex<http1::SendRequest<Body>>),
    H2(http2::SendRequest<Body>),
}

/// One established upstream connection.
struct Conn {
    sender: Sender,
    version: Version,
    /// Set by the connection driver when the connection ends and by a send
    /// that failed; a broken connection is never handed out again.
    broken: Arc<AtomicBool>,
}

impl Conn {
    /// Marked broken, or closed by the peer (an upstream `Connection: close`
    /// lands here before the driver task has observed the end).
    fn broken(&self) -> bool {
        self.broken.load(Ordering::Relaxed)
            || match &self.sender {
                Sender::H1(sender) => sender.try_lock().is_ok_and(|s| s.is_closed()),
                Sender::H2(sender) => sender.is_closed(),
            }
    }

    fn mark_broken(&self) {
        self.broken.store(true, Ordering::Relaxed);
    }
}

struct Idle {
    conn: Arc<Conn>,
    since: Instant,
}

/// Idle HTTP/1 connections, one shard per target.
struct Pool {
    shards: DashMap<UpstreamTarget, VecDeque<Idle>>,
    idle_total: AtomicUsize,
    /// The idle connections the last sweep (or rebuild) saw, newest first, so
    /// a return to a full pool pops the oldest without visiting every shard.
    /// At most `MAX_IDLE_TOTAL` entries; ones taken since are skipped.
    oldest: Mutex<Vec<(Instant, UpstreamTarget)>>,
    /// `proxy_upstream_pool_events_total{event}`: every decision the pool
    /// takes, so connection churn is visible on :9090 instead of in `ss`.
    events: IntCounterVec,
    /// The per-request events, resolved once.
    reuse: IntCounter,
    returned: IntCounter,
    h2_reuse: IntCounter,
}

impl Pool {
    fn new() -> Self {
        let events = IntCounterVec::new(
            Opts::new("proxy_upstream_pool_events_total", "Upstream connection pool decisions by event"),
            &["event"],
        )
        .expect("static metric definition");
        // A second Upstream in one process (tests) shares the registry; the
        // counters still work unregistered.
        if let Err(e) = prometheus::register(Box::new(events.clone())) {
            log::warn!("proxy_upstream_pool_events_total not registered: {e}");
        }
        Self {
            shards: DashMap::new(),
            idle_total: AtomicUsize::new(0),
            oldest: Mutex::new(Vec::new()),
            reuse: events.with_label_values(&["reuse"]),
            returned: events.with_label_values(&["returned"]),
            h2_reuse: events.with_label_values(&["h2_reuse"]),
            events,
        }
    }

    fn event(&self, name: &str) {
        self.events.with_label_values(&[name]).inc();
    }

    /// A healthy, unexpired idle connection for `target`, if any.
    fn take(&self, target: &UpstreamTarget) -> Option<Arc<Conn>> {
        let Some(mut shard) = self.shards.get_mut(target) else {
            self.event("miss_no_shard");
            return None;
        };
        while let Some(idle) = shard.pop_front() {
            self.idle_total.fetch_sub(1, Ordering::Relaxed);
            if idle.since.elapsed() >= IDLE_TIMEOUT {
                self.event("idle_expired");
            } else if idle.conn.broken() {
                self.event("idle_broken");
            } else {
                self.reuse.inc();
                return Some(idle.conn);
            }
        }
        self.event("miss_empty");
        None
    }

    /// Drop idle connections older than `max_age` from every shard, forget
    /// empty shards, and list what is left oldest last for `evict_oldest`.
    /// `take` only evicts from the shard it is asked for, so without this a
    /// target that stopped receiving traffic would keep its expired
    /// connections counted against the pod's budget.
    fn sweep(&self, max_age: Duration) -> usize {
        let mut evicted = 0;
        self.shards.retain(|_, shard| {
            let before = shard.len();
            shard.retain(|idle| idle.since.elapsed() < max_age);
            evicted += before - shard.len();
            !shard.is_empty()
        });
        let left = self.idle_newest_first();
        *self.oldest.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = left;
        if evicted > 0 {
            self.idle_total.fetch_sub(evicted, Ordering::Relaxed);
            self.events.with_label_values(&["idle_expired"]).inc_by(evicted as u64);
        }
        evicted
    }

    /// Every idle connection, newest first, at most `MAX_IDLE_TOTAL`.
    fn idle_newest_first(&self) -> Vec<(Instant, UpstreamTarget)> {
        let mut idle: Vec<_> = self.shards.iter().flat_map(|shard| shard.iter().map(|idle| (idle.since, *shard.key())).collect::<Vec<_>>()).collect();
        idle.sort_unstable_by_key(|(since, _)| std::cmp::Reverse(*since));
        idle.truncate(MAX_IDLE_TOTAL);
        idle
    }

    /// Drop the idle connection that has waited longest, whichever target
    /// it belongs to, from the list the last sweep made; once that is used
    /// up, the list is rebuilt with a pass over every shard. An eviction
    /// uses up an entry and a take leaves one stale, so that is at most once
    /// per `MAX_IDLE_TOTAL` evictions plus takes. Runs only when the pod's budget is full,
    /// so a connection that just finished a request displaces a stale one.
    fn evict_oldest(&self) -> bool {
        let mut oldest = self.oldest.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for rebuild in [false, true] {
            if rebuild {
                *oldest = self.idle_newest_first();
            }
            while let Some((since, target)) = oldest.pop() {
                let Some(mut shard) = self.shards.get_mut(&target) else { continue };
                // A shard holds the newest of its returns, oldest first: one
                // still there is at the front, or was taken already.
                if shard.front().is_none_or(|idle| idle.since > since) {
                    continue;
                }
                shard.pop_front();
                self.idle_total.fetch_sub(1, Ordering::Relaxed);
                self.event("evicted_oldest");
                return true;
            }
        }
        false
    }

    /// Return a connection; when the pod's budget is full the oldest idle
    /// connection makes room, and a full target drops it.
    fn put(&self, target: UpstreamTarget, conn: Arc<Conn>) {
        if self.idle_total.load(Ordering::Relaxed) >= MAX_IDLE_TOTAL && !self.evict_oldest() {
            self.event("return_dropped_pod_full");
            return;
        }
        let mut shard = self.shards.entry(target).or_default();
        if shard.len() >= MAX_IDLE_PER_TARGET {
            self.event("return_dropped_target_full");
            return;
        }
        shard.push_back(Idle { conn, since: Instant::now() });
        self.idle_total.fetch_add(1, Ordering::Relaxed);
        self.returned.inc();
    }
}

/// A connection on loan for one request. Returns to the pool on drop, which
/// the response body's guard delays until the body has been consumed.
struct Lease {
    conn: Arc<Conn>,
    target: UpstreamTarget,
    pool: Arc<Pool>,
    reusable: AtomicBool,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.reusable.load(Ordering::Relaxed) {
            self.pool.event("return_skipped_not_reusable");
        } else if self.conn.broken() {
            self.pool.event("return_skipped_broken");
        } else {
            self.pool.put(self.target, Arc::clone(&self.conn));
        }
    }
}

/// A response body holding its connection's lease. The lease goes back when
/// the body ends; a body that errors or is dropped before its end (the client
/// went away, or a body wrapper panicked) leaves unread bytes on an HTTP/1
/// connection, so that connection is never reused.
struct LeasedBody<B: StreamingBody> {
    body: B,
    lease: Option<Lease>,
}

impl<B> StreamingBody for LeasedBody<B>
where
    B: StreamingBody<Data = Bytes, Error: Into<BoxError>> + Unpin,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let polled = Pin::new(&mut self.body).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => drop(self.lease.take()),
            Poll::Ready(Some(Err(_))) => self.abandon(),
            _ => {}
        }
        polled.map(|frame| frame.map(|r| r.map_err(Into::into)))
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.body.size_hint()
    }
}

impl<B: StreamingBody> LeasedBody<B> {
    fn abandon(&mut self) {
        if let Some(lease) = self.lease.take() {
            lease.reusable.store(false, Ordering::Relaxed);
        }
    }
}

impl<B: StreamingBody> Drop for LeasedBody<B> {
    fn drop(&mut self) {
        if !self.body.is_end_stream() {
            self.abandon();
        }
    }
}

type Dialer = TlsConnector<TcpConnector<NoDelayConnector>>;

pub struct Upstream {
    dialer: Dialer,
    exec: Executor,
    pool: Arc<Pool>,
    /// Multiplexed HTTP/2 connections per target, used round-robin. A full
    /// set is only read; it is written when it fills or loses a connection.
    h2: DashMap<UpstreamTarget, Vec<Arc<Conn>>>,
    h2_next: AtomicUsize,
}

impl Upstream {
    pub fn new(exec: Executor) -> Self {
        let tcp = TcpConnector::new().with_connector(NoDelayConnector);
        let dialer = TlsConnector::auto(tcp).with_base_config(TlsClientConfig::default_http());
        let pool = Arc::new(Pool::new());
        let sweeper = Arc::clone(&pool);
        exec.spawn_task(async move {
            let mut tick = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                tick.tick().await;
                sweeper.sweep(IDLE_TIMEOUT);
            }
        });
        Self { dialer, exec, pool, h2: DashMap::new(), h2_next: AtomicUsize::new(0) }
    }

    /// Dial `target` and complete the handshake for the target's protocol.
    async fn connect(&self, req: &Request, target: UpstreamTarget) -> Result<Arc<Conn>, BoxError> {
        // The TLS connector reads its per-request parameters (server name,
        // trust anchors, client identity, verifier) from the connect request's
        // extensions, so they are forked from the request only when dialling.
        // TargetHttpVersion pins the ALPN offer to the one protocol the
        // handshake below speaks.
        let extensions = req.extensions().fork();
        extensions.insert(TargetHttpVersion(if target.h2 { Version::HTTP_2 } else { Version::HTTP_11 }));
        let connect_req = ConnectRequest::new_with_extensions(HostWithPort::from(target.addr), extensions)
            .with_application_protocol(if target.tls { Protocol::HTTPS } else { Protocol::HTTP });
        self.pool.event("dial");
        let EstablishedClientConnection { conn: io, .. } = self.dialer.connect(connect_req).await?;
        let broken = Arc::new(AtomicBool::new(false));

        if target.h2 {
            let mut builder = http2::Builder::new(self.exec.clone());
            builder.set_initial_stream_window_size(UPSTREAM_H2_STREAM_WINDOW);
            builder.set_initial_connection_window_size(UPSTREAM_H2_CONNECTION_WINDOW);
            builder.set_max_concurrent_streams(H2_MAX_CONCURRENT_STREAMS);
            builder.set_keep_alive_interval(H2_KEEPALIVE);
            let (sender, conn) = builder.handshake(io).await?;
            let flag = Arc::clone(&broken);
            let pool = Arc::clone(&self.pool);
            self.exec.spawn_task(async move {
                match conn.await {
                    Ok(()) => pool.event("h2_conn_ended"),
                    Err(e) => {
                        debug!("upstream h2 connection ended: {e}");
                        pool.event("h2_conn_error");
                    }
                }
                flag.store(true, Ordering::Relaxed);
            });
            Ok(Arc::new(Conn { sender: Sender::H2(sender), version: Version::HTTP_2, broken }))
        } else {
            let mut builder = http1::Builder::new();
            builder.try_set_max_buf_size(H1_CLIENT_MAX_BUF)?;
            let (sender, conn) = builder.handshake(io).await?;
            let conn = conn.with_upgrades();
            let flag = Arc::clone(&broken);
            let pool = Arc::clone(&self.pool);
            self.exec.spawn_task(async move {
                match conn.await {
                    Ok(()) => pool.event("h1_conn_ended"),
                    Err(e) => {
                        debug!("upstream h1 connection ended: {e}");
                        pool.event("h1_conn_error");
                    }
                }
                flag.store(true, Ordering::Relaxed);
            });
            Ok(Arc::new(Conn {
                sender: Sender::H1(tokio::sync::Mutex::new(sender)),
                version: Version::HTTP_11,
                broken,
            }))
        }
    }

    /// The next connection of `target`'s full HTTP/2 set. None while the set
    /// is filling, or when the pick was broken: the set drops its broken
    /// connections and the caller dials a replacement.
    fn h2_pick(&self, target: &UpstreamTarget) -> Option<Arc<Conn>> {
        let conn = {
            let conns = self.h2.get(target)?;
            if conns.len() < H2_CONNS_PER_TARGET {
                return None;
            }
            Arc::clone(&conns[self.h2_next.fetch_add(1, Ordering::Relaxed) % conns.len()])
        };
        if conn.broken() {
            if let Some(mut conns) = self.h2.get_mut(target) {
                conns.retain(|c| !c.broken());
            }
            return None;
        }
        Some(conn)
    }

    fn h2_add(&self, target: UpstreamTarget, conn: &Arc<Conn>) {
        let mut conns = self.h2.entry(target).or_default();
        if conns.len() < H2_CONNS_PER_TARGET {
            conns.push(Arc::clone(conn));
        }
    }

    async fn lease(&self, req: &Request, target: UpstreamTarget) -> Result<Lease, BoxError> {
        let pool = Arc::clone(&self.pool);
        if target.h2 {
            // Fill the target's set first, then rotate through it.
            let conn = match self.h2_pick(&target) {
                Some(c) => {
                    self.pool.h2_reuse.inc();
                    c
                }
                None => {
                    let c = self.connect(req, target).await?;
                    self.h2_add(target, &c);
                    c
                }
            };
            // Shared, never returned to the HTTP/1 idle list.
            return Ok(Lease { conn, target, pool, reusable: AtomicBool::new(false) });
        }
        let conn = match self.pool.take(&target) {
            Some(c) => c,
            None => self.connect(req, target).await?,
        };
        Ok(Lease { conn, target, pool, reusable: AtomicBool::new(true) })
    }
}

impl Upstream {
    /// Send `req` to `target` and return its response; the connection goes
    /// back to the pool once the response body has been consumed.
    pub async fn send(&self, req: Request, target: UpstreamTarget) -> Result<Response, BoxError> {
        // The connection task polls the body: a panic there fails this exchange.
        let mut req = req.map(|body| super::CatchBody::wrap(body, "request body"));
        let lease = self.lease(&req, target).await?;
        let conn = &lease.conn;
        adapt_request_version(&mut req, conn.version)?;

        let sent = match &conn.sender {
            Sender::H1(sender) => {
                let mut sender = sender.lock().await;
                match sender.ready().await {
                    Ok(()) => sender.send_request(req).await,
                    Err(e) => Err(e),
                }
            }
            Sender::H2(sender) => {
                let mut sender = sender.clone();
                match sender.ready().await {
                    Ok(()) => sender.send_request(req).await,
                    Err(e) => Err(e),
                }
            }
        };
        let resp = match sent {
            Ok(resp) => resp,
            Err(e) => {
                conn.mark_broken();
                self.pool.event("send_failed");
                return Err(e.into());
            }
        };
        // An upgraded HTTP/1 connection belongs to the two byte streams now.
        if resp.extensions().contains::<OnUpgrade>() {
            lease.reusable.store(false, Ordering::Relaxed);
        }
        Ok(resp.map(|body| Body::new(LeasedBody { body, lease: Some(lease) })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::extensions::Extensions;
    use std::pin::Pin;
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, AsyncWrite, DuplexStream, ReadBuf};

    /// A duplex stream with extensions: what the handshakes need from IO.
    struct TestIo(DuplexStream, Extensions);

    impl ExtensionsRef for TestIo {
        fn extensions(&self) -> &Extensions {
            &self.1
        }
    }
    impl AsyncRead for TestIo {
        fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for TestIo {
        fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(cx, buf)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(cx)
        }
    }

    fn target(port: u16, tls_key: u64, h2: bool) -> UpstreamTarget {
        UpstreamTarget { addr: format!("10.0.0.1:{port}").parse().unwrap(), tls: tls_key != 0, tls_key, h2 }
    }

    /// An HTTP/1 connection whose peer never answers: enough for the pool.
    async fn conn() -> Arc<Conn> {
        let (a, b) = tokio::io::duplex(4096);
        // Keep the peer open and drive the connection so it counts as live.
        tokio::spawn(async move {
            let _peer = b;
            std::future::pending::<()>().await
        });
        let (sender, conn) = http1::Builder::new().handshake::<_, Body>(TestIo(a, Extensions::new())).await.unwrap();
        tokio::spawn(conn);
        Arc::new(Conn {
            sender: Sender::H1(tokio::sync::Mutex::new(sender)),
            version: Version::HTTP_11,
            broken: Arc::new(AtomicBool::new(false)),
        })
    }

    #[tokio::test]
    async fn pool_keys_on_target_tls_identity_and_protocol() {
        let pool = Pool::new();
        let a = target(8080, 0, false);
        let b = target(8080, 7, false);
        let c = target(8080, 0, true);
        pool.put(a, conn().await);
        assert!(pool.take(&b).is_none(), "another TLS policy never gets this connection");
        assert!(pool.take(&c).is_none(), "another protocol never gets this connection");
        assert!(pool.take(&a).is_some());
        assert!(pool.take(&a).is_none(), "taken");
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn pool_discards_broken_connections_and_caps_each_target() {
        let pool = Pool::new();
        let a = target(8080, 0, false);
        let broken = conn().await;
        broken.mark_broken();
        pool.put(a, broken);
        assert!(pool.take(&a).is_none(), "a broken connection is discarded on take");
        for _ in 0..(MAX_IDLE_PER_TARGET + 5) {
            pool.put(a, conn().await);
        }
        assert_eq!(pool.shards.get(&a).unwrap().len(), MAX_IDLE_PER_TARGET);
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_PER_TARGET);
    }

    #[tokio::test]
    async fn expired_idle_connections_of_a_quiet_target_free_the_pod_budget() {
        let pool = Pool::new();
        let quiet = target(8080, 0, false);
        for _ in 0..3 {
            pool.put(quiet, conn().await);
        }
        assert_eq!(pool.sweep(IDLE_TIMEOUT), 0, "fresh connections stay");
        assert_eq!(pool.sweep(Duration::ZERO), 3, "expired ones go, whoever asks");
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 0);
        assert!(!pool.shards.contains_key(&quiet), "empty shards are forgotten");
    }

    /// Fill the pod budget across `n` targets, oldest first.
    async fn full_pool(n: usize) -> (Pool, Vec<UpstreamTarget>) {
        let pool = Pool::new();
        let targets: Vec<_> = (0..n).map(|i| target(9000 + i as u16, 0, false)).collect();
        for t in &targets {
            for _ in 0..MAX_IDLE_TOTAL / n {
                pool.put(*t, conn().await);
            }
        }
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL);
        (pool, targets)
    }

    #[tokio::test]
    async fn a_full_pod_budget_evicts_the_oldest_idle_connection_not_the_returning_one() {
        let (pool, targets) = full_pool(MAX_IDLE_TOTAL / MAX_IDLE_PER_TARGET).await;
        // Make one specific connection the oldest without expiring anything.
        pool.shards.get_mut(&targets[1]).unwrap().front_mut().unwrap().since -= Duration::from_secs(1);
        pool.sweep(IDLE_TIMEOUT);
        let newcomer = target(8081, 0, false);
        pool.put(newcomer, conn().await);
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL, "budget holds");
        assert_eq!(pool.shards.get(&newcomer).unwrap().len(), 1, "the returning connection is kept");
        assert_eq!(pool.shards.get(&targets[1]).unwrap().len(), MAX_IDLE_PER_TARGET - 1, "the oldest one left");
        // One taken since the sweep is skipped, not counted twice.
        assert!(pool.take(&targets[0]).is_some());
        pool.put(newcomer, conn().await);
        pool.put(newcomer, conn().await);
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL);
        assert_eq!(pool.shards.get(&targets[1]).unwrap().len(), MAX_IDLE_PER_TARGET - 1);
        assert_eq!(pool.shards.get(&targets[0]).unwrap().len(), MAX_IDLE_PER_TARGET - 2, "the oldest left were target 0's");
    }

    /// Before the first sweep, and once its list is used up, a return to a
    /// full pool still evicts the oldest idle connection rather than itself.
    #[tokio::test]
    async fn a_return_to_a_full_pool_evicts_when_the_sweep_list_is_used_up() {
        let (pool, targets) = full_pool(MAX_IDLE_TOTAL / MAX_IDLE_PER_TARGET).await;
        let newcomer = target(8081, 0, false);
        for _ in 0..3 {
            pool.put(newcomer, conn().await);
        }
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL, "budget holds");
        assert_eq!(pool.shards.get(&newcomer).unwrap().len(), 3, "every return is kept");
        assert_eq!(pool.shards.get(&targets[0]).unwrap().len(), MAX_IDLE_PER_TARGET - 3, "the oldest made room");

        // Every connection the sweep listed is taken and replaced: the list
        // holds only stale entries.
        pool.sweep(IDLE_TIMEOUT);
        for t in targets.iter().chain([&newcomer]) {
            while pool.take(t).is_some() {}
        }
        for t in &targets {
            for _ in 0..MAX_IDLE_PER_TARGET {
                pool.put(*t, conn().await);
            }
        }
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), MAX_IDLE_TOTAL);
        pool.put(newcomer, conn().await);
        assert_eq!(pool.shards.get(&newcomer).map(|s| s.len()), Some(1), "the return is kept");
        assert_eq!(pool.shards.get(&targets[0]).unwrap().len(), MAX_IDLE_PER_TARGET - 1, "the oldest made room");
    }

    /// A return to a full pool touches the returning target's shard and the
    /// oldest connection's, never the rest: one held elsewhere does not
    /// stall it.
    #[tokio::test]
    async fn a_return_to_a_full_pool_does_not_sweep_every_shard() {
        let (pool, targets) = full_pool(64).await;
        pool.sweep(IDLE_TIMEOUT);
        let pool = Arc::new(pool);
        let (oldest, returning) = (targets[0], target(8081, 0, false));
        // A target whose shard neither of those two shares, held by a writer.
        let held = targets[1..]
            .iter()
            .find_map(|t| {
                let guard = pool.shards.get_mut(t)?;
                let apart = !pool.shards.try_get_mut(&oldest).is_locked() && pool.shards.try_entry(returning).is_some();
                apart.then_some(guard)
            })
            .expect("some target shares no shard with the two");
        let returned = tokio::task::spawn_blocking({
            let (pool, conn) = (Arc::clone(&pool), conn().await);
            move || pool.put(returning, conn)
        });
        let finished = tokio::time::timeout(Duration::from_secs(2), returned).await;
        drop(held);
        assert!(finished.is_ok(), "the return waited on a shard it has no business with");
        assert_eq!(pool.shards.get(&returning).unwrap().len(), 1);
        assert_eq!(pool.shards.get(&oldest).unwrap().len(), MAX_IDLE_TOTAL / 64 - 1, "the oldest connection made room");
    }

    #[tokio::test]
    async fn a_lease_returns_its_connection_only_when_reusable_and_healthy() {
        let pool = Arc::new(Pool::new());
        let a = target(8080, 0, false);
        drop(Lease { conn: conn().await, target: a, pool: Arc::clone(&pool), reusable: AtomicBool::new(true) });
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 1);
        drop(Lease { conn: conn().await, target: a, pool: Arc::clone(&pool), reusable: AtomicBool::new(false) });
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 1, "an upgraded connection is not pooled");
        let broken = conn().await;
        broken.mark_broken();
        drop(Lease { conn: broken, target: a, pool: Arc::clone(&pool), reusable: AtomicBool::new(true) });
        assert_eq!(pool.idle_total.load(Ordering::Relaxed), 1, "a broken connection is not pooled");
    }

    /// A plaintext HTTP/1 server that answers every request with a 1 KiB
    /// body on the same connection and counts the connections it accepted.
    async fn echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            loop {
                let (mut sock, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let n = match sock.read(&mut chunk).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&chunk[..n]);
                        while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            buf.drain(..end + 4);
                            let mut resp = b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n".to_vec();
                            resp.extend(std::iter::repeat_n(b'x', 1024));
                            if sock.write_all(&resp).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    fn get(addr: SocketAddr) -> Request {
        Request::builder().uri(format!("http://{addr}/")).body(Body::empty()).unwrap()
    }

    fn plain(addr: SocketAddr) -> UpstreamTarget {
        UpstreamTarget { addr, tls: false, tls_key: 0, h2: false }
    }

    /// A keep-alive backend whose 1024-byte answers arrive in two halves,
    /// 300 ms apart, so a reader can stop in the middle of one.
    async fn halves_server() -> (SocketAddr, Arc<AtomicUsize>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut chunk = [0u8; 4096];
                    while matches!(sock.read(&mut chunk).await, Ok(n) if n > 0) {
                        let mut head = b"HTTP/1.1 200 OK\r\ncontent-length: 1024\r\n\r\n".to_vec();
                        head.extend([b'x'; 512]);
                        if sock.write_all(&head).await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(300)).await;
                        if sock.write_all(&[b'x'; 512]).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (addr, accepted)
    }

    /// Passes the first frame on, then panics: a body wrapper (usage
    /// metering) failing in the middle of an upstream answer.
    struct PanicsAfterFirstFrame(Body, bool);

    impl StreamingBody for PanicsAfterFirstFrame {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            assert!(!self.1, "injected response body panic");
            let polled = Pin::new(&mut self.0).poll_frame(cx);
            self.1 = matches!(polled, Poll::Ready(Some(Ok(_))));
            polled
        }
    }

    #[tokio::test]
    async fn a_response_body_that_panics_mid_stream_does_not_return_its_connection() {
        use rama::http::body::util::BodyExt;
        let (addr, accepted) = halves_server().await;
        let upstream = Upstream::new(Executor::default());
        let resp = upstream.send(get(addr), plain(addr)).await.unwrap();
        let body = super::super::CatchBody::wrap(Body::new(PanicsAfterFirstFrame(resp.into_body(), false)), "response body");
        assert!(body.collect().await.is_err(), "the panic ends the body with an error");
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 0, "512 unread bytes: the connection is not pooled");
        let resp = upstream.send(get(addr), plain(addr)).await.unwrap();
        assert_eq!(resp.into_body().collect().await.unwrap().to_bytes().len(), 1024, "the next request is answered whole");
        assert_eq!(accepted.load(Ordering::SeqCst), 2, "on a new connection");
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 1, "a body read to its end returns its connection");
    }

    #[tokio::test]
    async fn sequential_requests_to_one_target_reuse_the_connection() {
        use rama::http::body::util::BodyExt;
        let (addr, accepted) = echo_server().await;
        let upstream = Upstream::new(Executor::default());
        for _ in 0..5 {
            let resp = upstream.send(get(addr), plain(addr)).await.unwrap();
            assert_eq!(resp.status(), 200);
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(body.len(), 1024);
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "five sequential requests must ride one connection");
        assert_eq!(upstream.pool.idle_total.load(Ordering::Relaxed), 1);
    }

    /// The real shape: a Rama HTTP/1 server forwards through `Upstream`
    /// and a keep-alive client sends requests back to back. The upstream
    /// connection must be back in the pool before the next request lands.
    #[tokio::test]
    async fn back_to_back_proxied_requests_reuse_the_upstream_connection() {
        use rama::http::server::HttpServer;
        use rama::rt::Executor;
        use rama::service::service_fn;
        use rama::Service;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (addr, accepted) = echo_server().await;
        let upstream = Arc::new(Upstream::new(Executor::default()));
        let forward = {
            let upstream = Arc::clone(&upstream);
            service_fn(move |req: Request| {
                let upstream = Arc::clone(&upstream);
                async move {
                    Ok::<_, std::convert::Infallible>(match upstream.send(req, plain(addr)).await {
                        Ok(resp) => resp,
                        Err(e) => Response::builder().status(502).body(Body::from(e.to_string())).unwrap(),
                    })
                }
            })
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let server = HttpServer::auto(Executor::default()).service(forward);
            loop {
                let (sock, _) = listener.accept().await.unwrap();
                let server = server.clone();
                tokio::spawn(async move {
                    let _ = server.serve(rama::tcp::TcpStream::new(sock)).await;
                });
            }
        });

        let mut client = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let mut buf = vec![0u8; 8192];
        for _ in 0..8 {
            client.write_all(b"GET /echo HTTP/1.1\r\nhost: bench\r\n\r\n").await.unwrap();
            let mut got = Vec::new();
            while !got.windows(4).any(|w| w == b"\r\n\r\n") || got.len() < head_len(&got) + 1024 {
                let n = client.read(&mut buf).await.unwrap();
                assert!(n > 0, "proxy closed the connection");
                got.extend_from_slice(&buf[..n]);
            }
        }
        assert_eq!(accepted.load(Ordering::SeqCst), 1, "eight back-to-back requests must ride one upstream connection");
    }

    fn head_len(bytes: &[u8]) -> usize {
        bytes.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4).unwrap_or(usize::MAX / 2)
    }

    #[tokio::test]
    async fn a_full_h2_set_rotates_and_replaces_a_broken_connection() {
        let upstream = Upstream::new(Executor::default());
        let t = target(8443, 0, true);
        let mut conns = Vec::new();
        for _ in 0..H2_CONNS_PER_TARGET {
            assert!(upstream.h2_pick(&t).is_none(), "a filling set asks for a dial");
            let c = conn().await;
            upstream.h2_add(t, &c);
            conns.push(c);
        }
        let first = upstream.h2_pick(&t).expect("a full set serves");
        let second = upstream.h2_pick(&t).expect("a full set serves");
        assert!(!Arc::ptr_eq(&first, &second), "round-robin, not one hot connection");
        conns[3].mark_broken();
        // Within one rotation the broken connection comes up, is not handed
        // out, and leaves the set.
        for _ in 0..H2_CONNS_PER_TARGET {
            match upstream.h2_pick(&t) {
                Some(c) => assert!(!Arc::ptr_eq(&c, &conns[3]), "the broken connection is never handed out"),
                None => break,
            }
        }
        assert_eq!(upstream.h2.get(&t).unwrap().len(), H2_CONNS_PER_TARGET - 1, "the broken connection left the set");
        assert!(upstream.h2_pick(&t).is_none(), "a short set dials until it is full again");
        upstream.h2_add(t, &conn().await);
        assert!(upstream.h2_pick(&t).is_some());
        assert_eq!(upstream.h2.get(&t).unwrap().len(), H2_CONNS_PER_TARGET);
    }

    #[tokio::test]
    async fn the_cached_pool_counters_are_the_labelled_series() {
        let pool = Pool::new();
        let a = target(8080, 0, false);
        let (reuse, returned) = (pool.events.with_label_values(&["reuse"]).get(), pool.events.with_label_values(&["returned"]).get());
        pool.put(a, conn().await);
        assert!(pool.take(&a).is_some());
        assert_eq!(pool.events.with_label_values(&["returned"]).get(), returned + 1);
        assert_eq!(pool.events.with_label_values(&["reuse"]).get(), reuse + 1);
    }
}
