//! Feed connections the listener manager accepted into a Rama service, the
//! way Rama's own `TcpListener::serve` would: on the original socket, with
//! `SocketInfo` (real peer address and listener port) on the stream.

use log::{debug, info};
use rama::extensions::ExtensionsRef;
use rama::graceful::ShutdownGuard;
use rama::net::stream::SocketInfo;
use rama::rt::Executor;
use rama::tcp::TcpStream;
use rama::Service;

/// Accept handed-off connections until the shutdown guard is cancelled:
/// new connections stop being taken, the ones in flight finish under the
/// executor's guard.
pub async fn handoff_loop<S>(mut rx: tokio::sync::mpsc::Receiver<std::net::TcpStream>, service: S, exec: Executor, guard: ShutdownGuard)
where
    S: Service<TcpStream, Error: std::fmt::Debug> + Clone,
{
    loop {
        let std_stream = tokio::select! {
            next = rx.recv() => match next {
                Some(s) => s,
                None => break,
            },
            () = guard.cancelled() => {
                info!("rama: shutdown signalled, no longer accepting connections");
                break;
            }
        };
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use rama::graceful::Shutdown;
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
        exec.spawn_task(handoff_loop(rx, slow_ok(exec.clone(), Duration::ZERO), exec.clone(), shutdown.guard()));

        let mut client = connected(&tx).await;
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

    #[tokio::test]
    async fn a_request_in_flight_finishes_before_the_drain_completes() {
        let (fire, signal) = tokio::sync::oneshot::channel::<()>();
        let shutdown = Shutdown::new(async move { let _ = signal.await; });
        let exec = Executor::graceful(shutdown.guard());
        let (tx, rx) = tokio::sync::mpsc::channel(4);
        exec.spawn_task(handoff_loop(rx, slow_ok(exec.clone(), Duration::from_millis(700)), exec.clone(), shutdown.guard()));

        let mut client = connected(&tx).await;
        client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(exec);
        fire.send(()).expect("signal");
        let started = std::time::Instant::now();
        let drained = shutdown.shutdown_with_limit(Duration::from_secs(5)).await;
        assert!(drained.is_ok(), "drain timed out with one request in flight: {drained:?}");
        assert!(started.elapsed() >= Duration::from_millis(500), "drain finished before the in-flight request did");
        assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));
    }

    const PANIC_CHILD: &str = "PORTUS_SERVE_PANIC_CHILD";

    /// `/handler-panic` panics in the handler, `/body-panic` sends one body
    /// frame and then panics, anything else answers `ok`.
    fn panicky() -> impl Service<Request, Output = Response, Error = std::convert::Infallible> + Clone {
        rama::service::service_fn(|req: Request| async move {
            match req.uri().path().map(|p| p.as_encoded_str().into_owned()).as_deref() {
                Some("/handler-panic") => panic!("injected handler panic"),
                Some("/body-panic") => Ok(Response::new(rama::http::Body::from_stream(futures::stream::unfold(false, |sent| async move {
                    assert!(!sent, "injected body panic");
                    Some((Ok::<_, std::io::Error>(bytes::Bytes::from_static(b"partial")), true))
                })))),
                _ => Ok(Response::new(rama::http::Body::from("ok"))),
            }
        })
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
            exec.spawn_task(handoff_loop(rx, crate::rama::proxy_server(exec.clone(), panicky()), exec.clone(), shutdown.guard()));

            // HTTP/1.1: a handler panic is a 500 and the same connection serves the next request.
            let mut client = connected(&tx).await;
            client.write_all(b"GET /handler-panic HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            let first = read_until(&mut client, "internal error").await;
            assert!(first.starts_with("HTTP/1.1 500"), "{first}");
            client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

            // HTTP/1.1: a body panic cuts the chunked body short and closes the connection.
            let mut client = connected(&tx).await;
            client.write_all(b"GET /body-panic HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            let mut cut = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut cut)).await.expect("closed in time").expect("read");
            let cut = String::from_utf8_lossy(&cut);
            assert!(cut.starts_with("HTTP/1.1 200") && cut.contains("partial"), "{cut}");
            assert!(!cut.ends_with("0\r\n\r\n"), "the body must not look complete: {cut}");
            let mut client = connected(&tx).await;
            client.write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n").await.expect("write");
            assert!(read_response(&mut client).await.starts_with("HTTP/1.1 200"));

            // HTTP/2: both panics stay on their stream; the connection serves the next request.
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
            // The reset can arrive with the headers or after them.
            let reset = match h2.send_request(get("/body-panic")).await {
                Err(e) => e.to_string(),
                Ok(answer) => answer.into_body().collect().await.err().map(|e| e.to_string()).unwrap_or_default(),
            };
            assert!(!reset.is_empty(), "the stream must end with an error");
            let answer = h2.send_request(get("/")).await.expect("h2 answer on the same connection");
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
        for injected in ["injected handler panic", "injected body panic"] {
            assert!(stderr.matches(injected).count() >= 2, "{injected} once per protocol:\n{stderr}");
        }
    }
}
