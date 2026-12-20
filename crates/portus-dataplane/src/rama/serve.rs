//! Feed connections the listener manager accepted into a Rama service, the
//! way Rama's own `TcpListener::serve` would: on the original socket, with
//! `SocketInfo` (real peer address and listener port) on the stream.

use log::{debug, info};
use rama::extensions::ExtensionsRef;
use rama::net::stream::SocketInfo;
use rama::rt::Executor;
use rama::tcp::TcpStream;
use rama::Service;

/// Serve handed-off connections until the listener manager closes the
/// channel, which it does once the drain delay is over and its listening
/// sockets are closed; every connection already accepted is still served.
/// The connections run on `exec`, under its shutdown guard.
pub async fn handoff_loop<S>(mut rx: tokio::sync::mpsc::Receiver<std::net::TcpStream>, service: S, exec: Executor)
where
    S: Service<TcpStream, Error: std::fmt::Debug> + Clone,
{
    while let Some(std_stream) = rx.recv().await {
        let stream = match tokio::net::TcpStream::from_std(std_stream) {
            Ok(s) => s,
            Err(e) => {
                debug!("rama: handed-off socket could not join the runtime: {e}");
                continue;
            }
        };
        let peer = match stream.peer_addr() {
            Ok(p) => p,
            Err(e) => {
                debug!("rama: handed-off socket has no peer address: {e}");
                continue;
            }
        };
        let local = stream.local_addr().ok();
        // Rama sets no socket options, so TCP_NODELAY is set here on every
        // accepted socket (the upstream connector sets it on dialled ones).
        // Without it, a response whose header and body are written separately
        // (bodies above hyper's coalescing threshold) stalls on Nagle +
        // delayed ACK: the 16 KB rungs measured p99 47 ms.
        if let Err(e) = stream.set_nodelay(true) {
            debug!("rama: TCP_NODELAY on handed-off socket: {e}");
        }
        let stream = TcpStream::new(stream);
        stream.extensions().insert(SocketInfo::new(local.map(Into::into), peer.into()));
        let service = service.clone();
        exec.spawn_task(async move {
            if let Err(e) = service.serve(stream).await {
                debug!("rama: connection from {peer} ended with an error: {e:?}");
            }
        });
    }
    info!("rama: the listener manager closed the hand-off channel; no longer accepting connections");
}

#[cfg(test)]
mod tests {
    use super::*;
    use portus_dataplane_core::l4_proxy::L4Drain;
    use portus_dataplane_core::readiness::Readiness;
    use rama::graceful::Shutdown;
    use std::sync::Arc;
    use rama::http::server::HttpServer;
    use rama::http::{Request, Response};
    use std::time::Duration;
    use rama::http::body::util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Answers every request with `200` after `delay`, on a server whose
    /// executor carries the shutdown guard, as `run` builds it.
    fn slow_ok(exec: Executor, delay: Duration) -> impl Service<TcpStream, Error: std::fmt::Debug> + Clone {
        HttpServer::auto(exec).service(rama::service::service_fn(move |_req: Request| async move {
            tokio::time::sleep(delay).await;
            Ok::<_, std::convert::Infallible>(Response::new(rama::http::Body::from("ok")))
        }))
    }

    /// A client connection handed to `handoff_loop`, with the client end
    /// returned for the test to drive.
    async fn connected(tx: &tokio::sync::mpsc::Sender<std::net::TcpStream>) -> tokio::net::TcpStream {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let client = tokio::net::TcpStream::connect(addr).await.expect("connect");
        let (server, _) = listener.accept().await.expect("accept");
        tx.send(server.into_std().expect("std")).await.expect("handoff");
        client
    }

    async fn read_response(client: &mut tokio::net::TcpStream) -> String {
        read_until(client, "ok").await
    }

    /// Read until the response ends with `end` or the connection closes.
    async fn read_until(client: &mut tokio::net::TcpStream, end: &str) -> String {
        let mut buf = vec![0u8; 4096];
        let mut out = String::new();
        loop {
            let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await.expect("response in time").expect("read");
            out.push_str(&String::from_utf8_lossy(&buf[..n]));
            if n == 0 || out.ends_with(end) {
                return out;
            }
        }
    }

    #[tokio::test]
    async fn an_idle_keep_alive_connection_does_not_hold_up_the_drain() {
        let (fire, signal) = tokio::sync::oneshot::channel::<()>();
        let shutdown = Shutdown::new(async move { let _ = signal.await; });
        let exec = Executor::graceful(shutdown.guard());
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        exec.spawn_task(handoff_loop(rx, slow_ok(exec.clone(), Duration::ZERO), exec.clone()));

        let mut client = connected(&tx).await;
        drop(tx);
        client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
        assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));
        // The connection stays open and idle; shutdown must not wait for it.
        // The executor carries a guard of its own, so the scope that awaits the
        // drain must not hold one.
        drop(exec);
        fire.send(()).expect("signal");
        let drained = shutdown.shutdown_with_limit(Duration::from_secs(3)).await;
        assert!(drained.is_ok(), "idle keep-alive connection held the drain: {drained:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn a_request_in_flight_finishes_before_the_drain_completes() {
        let (fire, signal) = tokio::sync::oneshot::channel::<()>();
        let shutdown = Shutdown::new(async move { let _ = signal.await; });
        let exec = Executor::graceful(shutdown.guard());
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        // The server's own executor holds no guard, so only handoff_loop's
        // spawn can keep the drain waiting; the request closes the
        // connection, so the connection ends with the response.
        let server = slow_ok(Executor::default(), Duration::from_millis(700));
        exec.spawn_task(handoff_loop(rx, server, exec.clone()));

        let mut client = connected(&tx).await;
        drop(tx);
        client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\nconnection: close\r\n\r\n").await.expect("write");
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(exec);
        fire.send(()).expect("signal");
        let started = tokio::time::Instant::now();
        let drained = shutdown.shutdown_with_limit(Duration::from_secs(5)).await;
        assert!(drained.is_ok(), "drain timed out with one request in flight: {drained:?}");
        assert!(started.elapsed() >= Duration::from_millis(500), "drain finished before the in-flight request did");
        assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));
    }

    const PANIC_CHILD: &str = "PORTUS_SERVE_PANIC_CHILD";

    #[derive(Clone, Copy, PartialEq)]
    enum Fault {
        /// The second poll panics.
        Poll,
        /// `size_hint` panics.
        Hint,
        /// `is_end_stream` panics.
        End,
        /// Dropping the body panics (after it was sent whole).
        Drop,
    }

    /// Sends `partial` (7 bytes), then panics where `fault` says; `len` is the
    /// size it claims (None: unknown, so chunked on HTTP/1.1).
    struct Faulty {
        fault: Fault,
        len: Option<u64>,
        sent: bool,
    }

    impl Faulty {
        fn body(fault: Fault, len: Option<u64>) -> rama::http::Body {
            rama::http::Body::new(Self { fault, len, sent: false })
        }
    }

    impl rama::http::StreamingBody for Faulty {
        type Data = bytes::Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<rama::http::body::Frame<bytes::Bytes>, std::io::Error>>> {
            if !self.sent {
                self.sent = true;
                return std::task::Poll::Ready(Some(Ok(rama::http::body::Frame::data(bytes::Bytes::from_static(b"partial")))));
            }
            assert!(self.fault != Fault::Poll, "injected body panic");
            std::task::Poll::Ready(None)
        }

        fn is_end_stream(&self) -> bool {
            assert!(self.fault != Fault::End, "injected end panic");
            false
        }

        fn size_hint(&self) -> rama::http::body::SizeHint {
            assert!(self.fault != Fault::Hint, "injected hint panic");
            self.len.map_or_else(Default::default, rama::http::body::SizeHint::with_exact)
        }
    }

    impl Drop for Faulty {
        fn drop(&mut self) {
            assert!(self.fault != Fault::Drop, "injected drop panic");
        }
    }

    /// `/handler-panic` panics in the handler; `/body-panic` (chunked),
    /// `/length-panic` (Content-Length 100), `/hint-panic`, `/end-panic` and `/drop-panic`
    /// answer a [`Faulty`] body; anything else answers `ok`.
    fn panicky() -> impl Service<Request, Output = Response, Error = std::convert::Infallible> + Clone {
        rama::service::service_fn(|req: Request| async move {
            Ok(Response::new(match req.uri().path().map(|p| p.as_encoded_str().into_owned()).as_deref() {
                Some("/handler-panic") => panic!("injected handler panic"),
                Some("/body-panic") => Faulty::body(Fault::Poll, None),
                Some("/length-panic") => Faulty::body(Fault::Poll, Some(100)),
                Some("/hint-panic") => Faulty::body(Fault::Hint, None),
                Some("/end-panic") => Faulty::body(Fault::End, None),
                Some("/drop-panic") => Faulty::body(Fault::Drop, Some(7)),
                _ => rama::http::Body::from("ok"),
            }))
        })
    }

    /// Send `path` on a new HTTP/1.1 connection and read until the server closes it.
    async fn h1_until_closed(tx: &tokio::sync::mpsc::Sender<std::net::TcpStream>, path: &str) -> String {
        let mut client = connected(tx).await;
        client.write_all(format!("GET {path} HTTP/1.1\r\nhost: x\r\n\r\n").as_bytes()).await.expect("write");
        let mut out = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut out)).await.expect("closed in time").expect("read");
        String::from_utf8_lossy(&out).into_owned()
    }

    /// A backend that reads the whole request body, then answers `ok` (400
    /// when the body fails), on HTTP/1.1 and h2c.
    async fn reading_backend(exec: Executor) -> std::net::SocketAddr {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = HttpServer::auto(exec).service(rama::service::service_fn(|req: Request| async move {
            let mut answer = Response::new(rama::http::Body::from("ok"));
            if req.into_body().collect().await.is_err() {
                *answer.status_mut() = rama::http::StatusCode::BAD_REQUEST;
            }
            Ok::<_, std::convert::Infallible>(answer)
        }));
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                let server = server.clone();
                tokio::spawn(async move {
                    if let Err(e) = server.serve(TcpStream::new(sock)).await {
                        debug!("test backend connection ended: {e:?}");
                    }
                });
            }
        });
        addr
    }

    /// A ProxyService with one route, `app.test/` → `backend`, as the config
    /// receiver applies it.
    fn routed_proxy(exec: Executor, backend: std::net::SocketAddr) -> crate::rama::proxy::ProxyService {
        use portus_dataplane_core::config_receiver::{apply_config, ProxyState};
        use portus_types::{BackendEndpoint, BackendGroup, CompiledConfig, PathRule, RouteConfig};
        let state = ProxyState {
            snapshot: Default::default(),
            lbs: Default::default(),
            l4_config: Default::default(),
            tls_cert: Default::default(),
            tls_cert_notify: Default::default(),
            health_check_min_interval: Default::default(),
        };
        let port = u32::from(backend.port());
        apply_config(
            CompiledConfig {
                routes: vec![RouteConfig {
                    host: "app.test".into(),
                    paths: vec![PathRule { path: "/".into(), match_type: "Prefix".into() }],
                    service_name: "app".into(),
                    port,
                    ..Default::default()
                }],
                backends: vec![BackendGroup {
                    service_name: "app".into(),
                    port,
                    endpoints: vec![BackendEndpoint { address: "127.0.0.1".into(), port }],
                    health_check: None,
                    backend_tls: None,
                }],
                ..Default::default()
            },
            &state,
        );
        crate::rama::proxy::ProxyService::new(
            std::sync::Arc::clone(&state.snapshot),
            std::sync::Arc::new(portus_dataplane_core::metrics::ProxyMetrics::new()),
            std::sync::Arc::new(portus_dataplane_core::outlier::Outliers::new(Default::default())),
            crate::rama::client::Upstream::new(exec),
            None,
        )
    }

    /// The child side: the panic hook installed as in `main`, the server
    /// built as `run` builds it; any failed assertion aborts the child.
    fn panic_child() {
        portus_types::panic::abort_on_uncaught_panic();
        tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime").block_on(async {
            let (_fire, signal) = tokio::sync::oneshot::channel::<()>();
            let shutdown = Shutdown::new(async move { let _ = signal.await; });
            let exec = Executor::graceful(shutdown.guard());
            let (tx, rx) = tokio::sync::mpsc::channel(4);
            exec.spawn_task(handoff_loop(rx, crate::rama::proxy_server(exec.clone(), panicky()), exec.clone()));

            // HTTP/1.1: a handler panic is a 500, a body whose drop panics is
            // delivered whole; the same connection serves the next request.
            let mut client = connected(&tx).await;
            client.write_all(b"GET /handler-panic HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            let first = read_until(&mut client, "internal error").await;
            assert!(first.starts_with("HTTP/1.1 500"), "{first}");
            client.write_all(b"GET /drop-panic HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            let whole = read_until(&mut client, "partial").await;
            assert!(whole.starts_with("HTTP/1.1 200") && whole.contains("content-length: 7"), "{whole}");
            client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

            // HTTP/1.1: a body panic cuts the body short and closes the connection.
            let chunked = h1_until_closed(&tx, "/body-panic").await;
            assert!(chunked.starts_with("HTTP/1.1 200") && chunked.ends_with("partial\r\n"), "chunked body without its last chunk: {chunked:?}");
            let length = h1_until_closed(&tx, "/length-panic").await;
            assert!(length.contains("content-length: 100") && length.ends_with("\r\n\r\npartial"), "7 of 100 bytes: {length:?}");
            for path in ["/hint-panic", "/end-panic"] {
                let cut = h1_until_closed(&tx, path).await;
                assert!(cut.starts_with("HTTP/1.1 200") && !cut.ends_with("0\r\n\r\n"), "{path}: the body must not look complete: {cut:?}");
            }
            let mut client = connected(&tx).await;
            client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

            // HTTP/2: every panic stays on its stream; the connection serves the next request.
            let io = TcpStream::new(connected(&tx).await);
            let (mut h2, conn) = rama::http::core::client::conn::http2::Builder::new(exec.clone()).handshake(io).await.expect("h2 handshake");
            exec.spawn_task(async move {
                if let Err(e) = conn.await {
                    debug!("test h2 client connection ended: {e}");
                }
            });
            let get = |path: &str| Request::builder().uri(format!("http://x{path}")).body(rama::http::Body::empty()).expect("request");
            let answer = h2.send_request(get("/handler-panic")).await.expect("h2 answer");
            assert_eq!(answer.status(), 500);
            for path in ["/body-panic", "/length-panic", "/hint-panic", "/end-panic"] {
                // The reset can arrive with the headers or after them.
                let reset = match h2.send_request(get(path)).await {
                    Err(e) => e.to_string(),
                    Ok(answer) => answer.into_body().collect().await.err().map(|e| e.to_string()).unwrap_or_default(),
                };
                assert!(!reset.is_empty(), "{path}: the stream must end with an error");
            }
            let answer = h2.send_request(get("/drop-panic")).await.expect("h2 answer");
            assert_eq!(answer.into_body().collect().await.expect("body").to_bytes(), "partial");
            let answer = h2.send_request(get("/")).await.expect("h2 answer on the same connection");
            assert_eq!(answer.into_body().collect().await.expect("body").to_bytes(), "ok");

            // Upstream: a request body that panics while the connection task
            // sends it fails that exchange; the next one goes through. Through
            // a ProxyService route (HTTP/1.1 backend) the client sees 502.
            let backend = reading_backend(exec.clone()).await;
            let proxy = routed_proxy(exec.clone(), backend);
            let post = |body| {
                let mut req = Request::builder().method("POST").uri("/").header("host", "app.test").header("content-length", "100").body(body).expect("request");
                req.headers_mut().remove("transfer-encoding");
                req
            };
            let answer = proxy.serve(post(Faulty::body(Fault::Poll, Some(100)))).await.expect("infallible");
            assert_eq!(answer.status(), 502, "a request body panic is a failed exchange");
            let answer = proxy.serve(post(rama::http::Body::from("x".repeat(100)))).await.expect("infallible");
            assert_eq!(answer.into_body().collect().await.expect("body").to_bytes(), "ok", "the next request through the route");
            let upstream = crate::rama::client::Upstream::new(exec.clone());
            let h2c = crate::rama::client::UpstreamTarget { addr: backend, tls: false, tls_key: 0, h2: true };
            let failing = Request::builder().method("POST").uri(format!("http://{backend}/")).body(Faulty::body(Fault::Poll, Some(100))).expect("request");
            upstream.send(failing, h2c).await.expect_err("h2c: a request body panic fails the exchange");
            let answer = upstream.send(get("/"), h2c).await.expect("h2c: the next exchange");
            assert_eq!(answer.into_body().collect().await.expect("body").to_bytes(), "ok");
        });
    }

    #[test]
    fn panics_in_a_handler_or_a_response_body_spare_the_data_plane() {
        if std::env::var_os(PANIC_CHILD).is_some() {
            return panic_child();
        }
        let out = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["rama::serve::tests::panics_in_a_handler_or_a_response_body_spare_the_data_plane", "--exact", "--test-threads=1", "--nocapture"])
            .env(PANIC_CHILD, "1")
            .output()
            .expect("run the child");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "{:?}\n{stderr}", out.status);
        // Each injected panic went through the hook (reported) and was caught.
        for injected in ["injected handler panic", "injected body panic", "injected hint panic", "injected end panic", "injected drop panic"] {
            assert!(stderr.matches(injected).count() >= 2, "{injected} once per protocol:\n{stderr}");
        }
    }

    #[tokio::test]
    async fn a_connection_handed_off_during_the_drain_delay_is_served() {
        let (fire, signal) = tokio::sync::oneshot::channel::<()>();
        let readiness = Arc::new(Readiness::default());
        readiness.mark_configured();
        let l4 = L4Drain::default();
        let shutdown = super::super::drain::graceful_shutdown(signal, Duration::from_secs(60), readiness.clone(), l4.clone());
        let exec = Executor::graceful(shutdown.guard());
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        exec.spawn_task(handoff_loop(rx, slow_ok(exec.clone(), Duration::ZERO), exec.clone()));

        fire.send(()).expect("signal");
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(!readiness.is_ready(), "unready once signalled");
        let mut client = connected(&tx).await;
        client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
        assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"), "a new connection during the delay is served");
        assert!(!l4.is_stopped(), "the listening sockets stay open during the delay");
    }
}
