//! Request-body scanning for AI routes: read frames until the core's
//! scanner has what it needs, then hand the backend a body that replays the
//! held frames before the rest of the stream. Nothing is copied: held frames
//! are the `Bytes` the server produced, and the size hint stays exact so the
//! upstream request keeps its Content-Length.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use rama::error::BoxError;
use rama::http::body::util::BodyExt;
use rama::http::body::{Frame, SizeHint};
use rama::http::{Body, StatusCode, StreamingBody};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use portus_dataplane_core::ai::scan::Progress;
use portus_dataplane_core::plan::BodyNeed;
use portus_dataplane_core::router::BodyFields;

/// What [`scan_body`] read: the fields, why a JSON-RPC server could read
/// the body differently (`plan::unreadable_body`), and the body to forward.
pub struct Scanned {
    pub fields: BodyFields,
    pub unreadable: Option<String>,
    pub body: Body,
}

/// How long a scanned body has, from the start of its scan, to be read as
/// far as the scan needs: 408 after. Bodies are read before authentication.
pub const BODY_READ_DEADLINE: Duration = Duration::from_secs(10);

/// Bytes every request body held for scanning may use together in this
/// process (`PORTUS_BODY_BUFFER_MIB`, default 256). Bodies are read before
/// authentication, so without it unauthenticated clients could fill memory
/// 8 MiB a stream; past it a request gets 503.
pub fn body_budget() -> &'static Arc<Semaphore> {
    static BUDGET: OnceLock<Arc<Semaphore>> = OnceLock::new();
    BUDGET.get_or_init(|| Arc::new(Semaphore::new(budget_bytes(std::env::var("PORTUS_BODY_BUFFER_MIB").ok().as_deref()))))
}

fn budget_bytes(raw: Option<&str>) -> usize {
    const DEFAULT_MIB: usize = 256;
    let mib = match raw.map(str::trim).filter(|v| !v.is_empty()) {
        None => DEFAULT_MIB,
        Some(v) => v.parse().ok().filter(|m: &usize| *m > 0).unwrap_or_else(|| {
            log::warn!("PORTUS_BODY_BUFFER_MIB={v:?} is not a positive whole number of MiB; using {DEFAULT_MIB}");
            DEFAULT_MIB
        }),
    };
    mib.saturating_mul(1 << 20).min(Semaphore::MAX_PERMITS)
}

/// Read `body` until the wanted fields are known (or the body ends, or it is
/// malformed), holding at most `need.max_bytes` and drawing every held byte
/// from `budget` (503 when it is spent), within [`BODY_READ_DEADLINE`]
/// (408). The returned body yields everything read so far followed by the
/// remainder, and gives the held bytes back to `budget` once they are sent.
pub async fn scan_body(mut body: Body, need: BodyNeed, budget: &Arc<Semaphore>) -> Result<Scanned, StatusCode> {
    let deadline = tokio::time::Instant::now() + BODY_READ_DEADLINE;
    let mut scanner = portus_dataplane_core::plan::body_scanner(&need);
    let mut held: VecDeque<Bytes> = VecDeque::new();
    let mut held_len = 0usize;
    let mut permit: Option<OwnedSemaphorePermit> = None;
    let mut trailers = None;
    let mut ended = false;
    loop {
        let next = tokio::time::timeout_at(deadline, body.frame()).await.map_err(|_| StatusCode::REQUEST_TIMEOUT)?;
        let Some(frame) = next else {
            ended = true;
            break;
        };
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        match frame.into_data() {
            Ok(data) => {
                held_len += data.len();
                if held_len > need.max_bytes {
                    return Err(StatusCode::PAYLOAD_TOO_LARGE);
                }
                let bytes = u32::try_from(data.len()).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
                let more = Arc::clone(budget).try_acquire_many_owned(bytes).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
                match permit.as_mut() {
                    Some(p) => p.merge(more),
                    None => permit = Some(more),
                }
                let progress = scanner.feed(&data);
                held.push_back(data);
                if progress != Progress::NeedMore {
                    break;
                }
            }
            Err(frame) => {
                // Trailers end the body; keep them for the backend.
                trailers = frame.into_trailers().ok();
                ended = true;
                break;
            }
        }
    }
    let fields = portus_dataplane_core::plan::body_fields_from(&scanner, &need);
    let unreadable = portus_dataplane_core::plan::unreadable_body(&scanner);
    let rest = if ended { None } else { Some(body) };
    let replay = Prefixed { held, held_len: held_len as u64, permit, trailers, rest };
    Ok(Scanned { fields, unreadable, body: Body::new(replay) })
}

/// Held frames first, then the unread remainder of the original body.
struct Prefixed {
    held: VecDeque<Bytes>,
    held_len: u64,
    /// The held bytes' share of the body budget, returned once they are sent.
    permit: Option<OwnedSemaphorePermit>,
    trailers: Option<rama::http::HeaderMap>,
    rest: Option<Body>,
}

impl StreamingBody for Prefixed {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(chunk) = self.held.pop_front() {
            self.held_len -= chunk.len() as u64;
            if self.held.is_empty() {
                self.permit = None;
            }
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if let Some(rest) = self.rest.as_mut() {
            return Pin::new(rest).poll_frame(cx);
        }
        Poll::Ready(self.trailers.take().map(|t| Ok(Frame::trailers(t))))
    }

    fn is_end_stream(&self) -> bool {
        self.held.is_empty() && self.trailers.is_none() && self.rest.as_ref().is_none_or(StreamingBody::is_end_stream)
    }

    fn size_hint(&self) -> SizeHint {
        match &self.rest {
            None => SizeHint::with_exact(self.held_len),
            Some(rest) => {
                let inner = rest.size_hint();
                let mut hint = SizeHint::new();
                hint.set_lower(self.held_len + inner.lower());
                if let Some(upper) = inner.upper() {
                    hint.set_upper(self.held_len + upper);
                }
                hint
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream::{self, StreamExt};
    use portus_dataplane_core::plan::{AI_BODY_KEYS, AI_BODY_SCAN_LIMIT};

    fn need() -> BodyNeed {
        BodyNeed { keys: AI_BODY_KEYS, max_bytes: AI_BODY_SCAN_LIMIT }
    }

    fn chunked(parts: &[&str]) -> Body {
        let items: Vec<Result<Bytes, BoxError>> = parts.iter().map(|p| Ok(Bytes::copy_from_slice(p.as_bytes()))).collect();
        Body::from_stream(stream::iter(items))
    }

    #[tokio::test]
    async fn fields_come_out_and_the_backend_sees_the_whole_body_unchanged() {
        let parts = [r#"{"max_tokens":1024,"messages":[{"role":"user","content":"hel"#, r#"lo {\"model\": 1}"}],"#, r#""model":"claude-opus-5","stream":true,"#, r#""metadata":{"user_id":"u1"}}"#];
        let Scanned { fields, body, .. } = scan_body(chunked(&parts), need(), body_budget()).await.unwrap();
        assert_eq!(fields, vec![("model", "claude-opus-5".to_string()), ("stream", "true".to_string()), ("max_tokens", "1024".to_string())]);
        let replayed = body.collect().await.unwrap().to_bytes();
        assert_eq!(replayed, Bytes::from(parts.concat()));
    }

    #[tokio::test]
    async fn an_mcp_tools_call_yields_method_and_tool_and_replays_unchanged() {
        let parts = [r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","#, r#""params":{"name":"github.search","arguments":{"q":"{\"name\":\"decoy\"}"}}}"#];
        let Scanned { fields, body, .. } = scan_body(chunked(&parts), need(), body_budget()).await.unwrap();
        assert_eq!(fields, vec![("method", "tools/call".to_string()), ("id", "3".to_string()), ("tool", "github.search".to_string())]);
        assert_eq!(body.collect().await.unwrap().to_bytes(), Bytes::from(parts.concat()));
    }

    #[tokio::test]
    async fn a_known_length_body_keeps_an_exact_size_hint() {
        let full = r#"{"model":"m","messages":[]}"#;
        let body = Body::new(rama::http::body::util::Full::new(Bytes::from(full)));
        let Scanned { fields, body: replay, .. } = scan_body(body, need(), body_budget()).await.unwrap();
        assert_eq!(fields, vec![("model", "m".to_string())]);
        assert_eq!(StreamingBody::size_hint(&replay).exact(), Some(full.len() as u64));
        assert!(!replay.is_end_stream());
        assert_eq!(replay.collect().await.unwrap().to_bytes(), Bytes::from(full));
    }

    #[tokio::test]
    async fn malformed_json_yields_no_fields_but_still_forwards() {
        let Scanned { fields, body, .. } = scan_body(chunked(&["not json at all"]), need(), body_budget()).await.unwrap();
        assert!(fields.is_empty());
        assert_eq!(body.collect().await.unwrap().to_bytes(), Bytes::from("not json at all"));
    }

    #[tokio::test]
    async fn bodies_over_the_limit_are_refused() {
        let big = format!(r#"{{"messages":[{{"content":"{}"}}],"model":"m"}}"#, "x".repeat(300));
        let status = scan_body(chunked(&[&big]), BodyNeed { keys: AI_BODY_KEYS, max_bytes: 256 }, body_budget()).await.err();
        assert_eq!(status, Some(StatusCode::PAYLOAD_TOO_LARGE));
    }

    /// Held bytes come out of one budget; a body over what is left is
    /// refused, and the budget comes back once the held bytes are sent.
    #[tokio::test]
    async fn held_bytes_draw_on_a_shared_budget_returned_once_they_are_sent() {
        let budget = Arc::new(Semaphore::new(100));
        let body = |n: usize| chunked(&[&format!(r#"{{"model":"{}"}}"#, "m".repeat(n - 12))]);
        let first = scan_body(body(80), need(), &budget).await.expect("80 of 100 bytes");
        assert_eq!(budget.available_permits(), 20);
        assert_eq!(scan_body(body(50), need(), &budget).await.err(), Some(StatusCode::SERVICE_UNAVAILABLE));
        assert_eq!(budget.available_permits(), 20, "a refused body gives back what it drew");
        let mut sent = first.body;
        assert_eq!(sent.frame().await.and_then(|f| f.ok()).and_then(|f| f.into_data().ok()).map(|d| d.len()), Some(80));
        assert_eq!(budget.available_permits(), 100, "sent bytes are returned while the body is still open");
        assert!(scan_body(body(50), need(), &budget).await.is_ok());
        assert_eq!((budget_bytes(None), budget_bytes(Some("1")), budget_bytes(Some("0")), budget_bytes(Some("x"))), (256 << 20, 1 << 20, 256 << 20, 256 << 20));
    }

    /// A body that stops arriving is refused at the deadline, not held.
    #[tokio::test(start_paused = true)]
    async fn a_body_not_read_within_the_deadline_is_refused_with_408() {
        let budget = Arc::new(Semaphore::new(1 << 20));
        let slow = |delay: Duration| {
            let parts: Vec<(Duration, &'static str)> = vec![(Duration::ZERO, r#"{"method":"tools/call","#), (delay, r#""params":{"name":"echo"}}"#)];
            Body::from_stream(stream::iter(parts).then(|(d, p)| async move {
                tokio::time::sleep(d).await;
                Ok::<_, BoxError>(Bytes::from_static(p.as_bytes()))
            }))
        };
        let late = scan_body(slow(BODY_READ_DEADLINE + Duration::from_secs(1)), need(), &budget).await;
        assert_eq!(late.err(), Some(StatusCode::REQUEST_TIMEOUT));
        assert_eq!(budget.available_permits(), 1 << 20, "the bytes held until then are given back");
        let in_time = scan_body(slow(BODY_READ_DEADLINE - Duration::from_secs(1)), need(), &budget).await;
        assert!(in_time.is_ok());
    }
}
