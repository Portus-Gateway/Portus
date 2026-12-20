//! Token budgets on the request path: a shared counter, synced.
//!
//! Every pod keeps, per (policy, subject), the window's global spend as of
//! its last sync plus what it has spent and reserved locally since. A
//! request reserves an estimate (the body's `max_tokens` plus a quarter of
//! its bytes) with one atomic add, is refused when the estimate does not
//! fit, and settles to the provider's real count when the response ends.
//! A background task ships every subject's unsynced spend to the ledger in
//! one call about once a second (a cold or fast-spending subject sooner),
//! and takes back the global totals. Overrun is therefore bounded by one
//! sync interval of spend across pods, plus the gap between an estimate and
//! reality; nothing is granted, so nothing is lost at the window end.
//! Counters of windows that have closed and hold nothing unsynced are
//! dropped.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use tokio::sync::{mpsc, Notify};

use super::usage::{Dialect, Tokens};
use crate::plan::Reply;
use portus_types::proto::portus::ledger::v1::budget_client::BudgetClient;
use portus_types::proto::portus::ledger::v1::{SpendSync, SyncBatch};

/// Fixed, UTC-aligned budget windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Window {
    Hourly,
    Daily,
    Monthly,
}

impl Window {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "HOURLY" => Some(Self::Hourly),
            "DAILY" => Some(Self::Daily),
            "MONTHLY" => Some(Self::Monthly),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hourly => "HOURLY",
            Self::Daily => "DAILY",
            Self::Monthly => "MONTHLY",
        }
    }

    /// End of the window containing `now_micros`, in unix microseconds.
    pub fn end_of(self, now_micros: u64) -> u64 {
        const MICROS: u64 = 1_000_000;
        let secs = now_micros / MICROS;
        match self {
            Self::Hourly => (secs / 3600 + 1) * 3600 * MICROS,
            Self::Daily => (secs / 86_400 + 1) * 86_400 * MICROS,
            Self::Monthly => {
                let days = secs / 86_400;
                let (y, m, _) = civil_from_days(days as i64);
                let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
                (days_from_civil(ny, nm, 1) as u64) * 86_400 * MICROS
            }
        }
    }
}

/// Whose counter a request spends from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Key,
    Tenant,
    Route,
    /// The user behind the call: the `auth.onBehalfOf` name when a trusted
    /// caller gave one, else the key (or OAuth subject) itself.
    Subject,
}

impl Scope {
    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_uppercase().as_str() {
            "KEY" => Some(Self::Key),
            "TENANT" => Some(Self::Tenant),
            "ROUTE" => Some(Self::Route),
            "SUBJECT" => Some(Self::Subject),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Key => "KEY",
            Self::Tenant => "TENANT",
            Self::Route => "ROUTE",
            Self::Subject => "SUBJECT",
        }
    }
}

/// What a budget counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unit {
    /// Input + output + cache tokens the provider reports (LLM routes).
    Tokens,
    /// Requests that reached the server (MCP routes: JSON-RPC calls).
    Calls,
}

impl Unit {
    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "TOKENS" | "" => Some(Self::Tokens),
            "CALLS" => Some(Self::Calls),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tokens => "TOKENS",
            Self::Calls => "CALLS",
        }
    }

    fn noun(self) -> &'static str {
        match self {
            Self::Tokens => "token",
            Self::Calls => "call",
        }
    }
}

/// An AIUsagePolicy as compiled onto a route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetPolicy {
    /// namespace/name of the AIUsagePolicy.
    pub id: Arc<str>,
    /// Units per window the subject is held to: the route's, or a key's own
    /// limit for this unit (see [`BudgetPolicy::for_key`]).
    pub limit: u64,
    /// The route policy's limit, before any key override.
    pub route_limit: u64,
    pub unit: Unit,
    pub window: Window,
    pub per: Scope,
    /// With no sync yet and the ledger unreachable: allow or refuse.
    pub fail_open: bool,
    /// `onExhausted.fallbackModel` on a token budget.
    pub fallback: Option<Fallback>,
}

/// What a spent token budget does instead of refusing: send the request to
/// a cheaper model, spending from a separate allowance so the cap stays a
/// cap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fallback {
    pub model: Arc<str>,
    /// Tokens per window the fallback may spend, per subject.
    pub overflow_limit: u64,
}

/// Suffix of the counter a fallback spends from.
pub const OVERFLOW_SUFFIX: &str = "#overflow";

/// Response header naming the model a spent budget fell back to.
pub const FALLBACK_HEADER: &str = "x-portus-fallback-model";

/// The request body with its top-level `model` replaced; `None` when the
/// body is not a JSON object.
pub fn rewrite_model(body: &[u8], model: &str) -> Option<Vec<u8>> {
    let mut v: serde_json::Value = serde_json::from_slice(body).ok()?;
    v.as_object_mut()?.insert("model".to_string(), serde_json::Value::String(model.to_string()));
    serde_json::to_vec(&v).ok()
}

impl BudgetPolicy {
    /// The policy as it applies to a key with its own limits: the key's
    /// limit for this policy's unit (tokens or calls) replaces the route's on
    /// `per: Key` and `per: Subject` counters (a tenant or route counter is
    /// shared, so a key cannot resize it). `0`: no override.
    pub fn for_key(&self, token_limit: u64, call_limit: u64) -> Option<Self> {
        let limit = match self.unit {
            Unit::Tokens => token_limit,
            Unit::Calls => call_limit,
        };
        (limit > 0 && matches!(self.per, Scope::Key | Scope::Subject)).then(|| Self { limit, ..self.clone() })
    }

    /// The counter a fallback spends from: same unit, window and subject,
    /// the overflow allowance as its limit, and no fallback of its own.
    pub fn overflow(&self) -> Option<Self> {
        let f = self.fallback.as_ref()?;
        let id: Arc<str> = Arc::from(format!("{}{OVERFLOW_SUFFIX}", self.id));
        Some(Self { id, limit: f.overflow_limit, route_limit: f.overflow_limit, fallback: None, ..self.clone() })
    }
}

/// How often a subject's unsynced spend is shipped to the ledger.
pub const SYNC_INTERVAL: Duration = Duration::from_secs(1);
/// Under `onLedgerUnavailable: Closed`, how long a counter may go without an
/// answer from the ledger and still decide locally. It covers losing a
/// ledger replica mid-sync: the next tick (1 s), the call to the lost
/// replica timing out (2 s) and reconnects through the Service (400 ms a try, three per tick), so a
/// replica failover refuses no one; and it caps what an outage lets through
/// to about five seconds of each pod's spend, not the whole outage.
const CLOSED_STALE: Duration = Duration::from_secs(5);
/// A counter the ledger has never answered (it refused the policy, or has
/// been unreachable since the counter was made) is dropped after this long
/// with no request holding it, so such counters cannot pile up.
const NEVER_ANSWERED: Duration = Duration::from_secs(600);
/// Unsynced spend above budget / this share triggers a sync at once.
const URGENT_SYNC_SHARE: u64 = 100;
/// Subjects per sync call (the ledger's limit); a pod holding more sends
/// several calls a tick.
pub const MAX_SYNC_SUBJECTS: usize = 4096;
/// Sync requests queued for the sync task. Each is one subject, or every
/// subject due on a tick.
const ASK_QUEUE: usize = 4096;

/// One subject's view of its window on this pod.
pub struct Counter {
    /// End of the window the figures below belong to; 0 before the first sync.
    window_end: AtomicU64,
    /// Global spend in the window as of the last sync.
    global_spent: AtomicU64,
    /// Actual tokens spent here since the last sync.
    unsynced_spent: AtomicU64,
    /// Estimates of requests in flight here.
    reserved: AtomicU64,
    /// The ledger has answered at least once for this window.
    synced: AtomicBool,
    /// A sync is in flight; no second one is queued.
    syncing: AtomicBool,
    /// Woken when a sync lands or fails, for the one bounded wait a cold
    /// subject makes before its first decision.
    settled: Notify,
    budget: AtomicU64,
    /// The route policy's limit, told to the ledger for /v1/limits.
    route_limit: AtomicU64,
    /// When the global total was last heard, unix µs; 0 before the first sync.
    synced_at: AtomicU64,
    /// When this pod made the counter, unix µs.
    created_at: AtomicU64,
    unit: Unit,
    per: Scope,
    fail_open: bool,
    window: std::sync::Mutex<Window>,
}

impl Counter {
    fn new(policy: &BudgetPolicy) -> Self {
        Self {
            window_end: AtomicU64::new(0),
            global_spent: AtomicU64::new(0),
            unsynced_spent: AtomicU64::new(0),
            reserved: AtomicU64::new(0),
            synced: AtomicBool::new(false),
            syncing: AtomicBool::new(false),
            settled: Notify::new(),
            budget: AtomicU64::new(policy.limit),
            route_limit: AtomicU64::new(policy.route_limit),
            synced_at: AtomicU64::new(0),
            created_at: AtomicU64::new(now_micros()),
            unit: policy.unit,
            per: policy.per,
            fail_open: policy.fail_open,
            window: std::sync::Mutex::new(policy.window),
        }
    }

    /// Tokens left in the window as this pod sees it right now; negative
    /// after an overrun.
    pub fn remaining(&self) -> i64 {
        self.budget.load(Ordering::Relaxed) as i64
            - self.global_spent.load(Ordering::Relaxed) as i64
            - self.unsynced_spent.load(Ordering::Relaxed) as i64
            - self.reserved.load(Ordering::Relaxed) as i64
    }

    /// Wait up to `timeout` for the in-flight sync. Only for a subject with
    /// no sync yet in this window: every later decision is local.
    pub async fn wait_for_sync(&self, timeout: Duration) {
        if !self.syncing.load(Ordering::Relaxed) {
            return;
        }
        let _ = tokio::time::timeout(timeout, self.settled.notified()).await;
    }

    /// The ledger's answer to a sync. The shipped delta was already taken
    /// out of `unsynced_spent` (swapped to 0) when the sync was sent, so
    /// what is there now was settled since and stays to be shipped next.
    fn apply_sync(&self, spent_total: u64, window_end: u64) {
        self.synced_at.store(now_micros(), Ordering::Relaxed);
        let previous = self.window_end.swap(window_end, Ordering::Relaxed);
        if previous != 0 && previous != window_end {
            // The ledger is in a newer window than this pod's figures; what
            // was settled since belonged to the old one and is gone with it.
            self.unsynced_spent.store(0, Ordering::Relaxed);
        }
        self.global_spent.store(spent_total, Ordering::Relaxed);
        self.synced.store(true, Ordering::Relaxed);
        self.syncing.store(false, Ordering::Relaxed);
        self.settled.notify_waiters();
    }

    /// A sync that did not get through. Its delta, spent in the window
    /// ending at `window_end`, goes with the next attempt while that window
    /// is open; once it has closed the ledger would count it in the new one,
    /// so it is dropped.
    fn sync_failed(&self, reported: u64, window_end: u64, now_micros: u64) {
        if now_micros < window_end {
            self.unsynced_spent.fetch_add(reported, Ordering::Relaxed);
        } else if reported > 0 {
            log::warn!("dropping {reported} unsynced budget spend: its window closed before the ledger took it");
        }
        self.syncing.store(false, Ordering::Relaxed);
        self.settled.notify_waiters();
    }

    /// Forget the window's figures: it ended.
    fn roll_over(&self) {
        self.window_end.store(0, Ordering::Relaxed);
        self.global_spent.store(0, Ordering::Relaxed);
        self.unsynced_spent.store(0, Ordering::Relaxed);
        self.synced.store(false, Ordering::Relaxed);
    }

    fn window(&self) -> Window {
        self.window.lock().map(|w| *w).unwrap_or(Window::Hourly)
    }
}

/// A request's hold on its subject's counter: the estimate reserved before
/// forwarding, replaced by the real count when the response ends.
pub struct Reservation {
    counter: Arc<Counter>,
    estimate: u64,
    settled: AtomicBool,
}

impl Reservation {
    /// Replace the estimate with what the provider reported. A call budget
    /// spends one unit per settled response whatever it carried.
    pub fn settle(&self, tokens: Option<&Tokens>) {
        if self.settled.swap(true, Ordering::Relaxed) {
            return;
        }
        let actual = match self.counter.unit {
            Unit::Tokens => tokens.map_or(0, |t| u64::from(t.input) + u64::from(t.output) + u64::from(t.cache_read) + u64::from(t.cache_creation)),
            Unit::Calls => 1,
        };
        self.counter.reserved.update(Ordering::Relaxed, Ordering::Relaxed, |v| v.saturating_sub(self.estimate));
        self.counter.unsynced_spent.fetch_add(actual, Ordering::Relaxed);
    }

    pub fn remaining(&self) -> i64 {
        self.counter.remaining()
    }
}

impl Drop for Reservation {
    fn drop(&mut self) {
        // A request that never produced a response cost no tokens; a call
        // budget still counts it (the server was reached).
        self.settle(None);
    }
}

impl std::fmt::Debug for Reservation {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Reservation({} tokens)", self.estimate)
    }
}

impl PartialEq for Reservation {
    fn eq(&self, other: &Self) -> bool {
        self.estimate == other.estimate && Arc::ptr_eq(&self.counter, &other.counter)
    }
}

impl Eq for Reservation {}

/// What the budget says about a request before it is forwarded.
#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Forward it; settle the reservation when the response ends.
    Allow(Reservation),
    /// The estimate does not fit in what is left; `retry_after_secs` is
    /// until the window resets, `needed` the request's estimate.
    Exhausted { retry_after_secs: u64, remaining: i64, needed: u64 },
    /// No sync for this window yet and none in hand.
    Unknown,
}

/// Tokens a request will cost, before the provider says: `max_tokens` for
/// the output plus roughly one token per four request bytes for the prompt.
pub fn estimate(max_tokens: Option<u64>, request_bytes: u64) -> u64 {
    max_tokens.unwrap_or(0) + request_bytes / 4
}

/// What to reserve for a request under `unit`.
pub fn cost(unit: Unit, max_tokens: Option<u64>, request_bytes: u64) -> u64 {
    match unit {
        Unit::Tokens => estimate(max_tokens, request_bytes),
        Unit::Calls => 1,
    }
}

pub(crate) struct SyncAsk {
    policy_id: Arc<str>,
    subject: Arc<str>,
    counter: Arc<Counter>,
}

/// Every counter on this pod and the channel to the sync task.
pub struct Budgets {
    counters: DashMap<(Arc<str>, Arc<str>), Arc<Counter>>,
    asks: mpsc::Sender<Vec<SyncAsk>>,
}

impl Budgets {
    /// Start the sync task against the ledger at `addr`.
    pub fn start(addr: String, node: String) -> Arc<Self> {
        Self::start_with(addr, node, crate::config_receiver::grpc_client_endpoint)
    }

    fn start_with(addr: String, node: String, endpoint_for: super::ledger::EndpointFor) -> Arc<Self> {
        let (asks, rx) = mpsc::channel(ASK_QUEUE);
        let budgets = Arc::new(Self { counters: DashMap::new(), asks });
        tokio::spawn(sync_loop(addr, node, rx, endpoint_for));
        tokio::spawn(tick_loop(Arc::clone(&budgets)));
        budgets
    }

    /// A `Budgets` whose asks are handed back for the test to answer.
    #[cfg(test)]
    pub(crate) fn detached() -> (Arc<Self>, mpsc::Receiver<Vec<SyncAsk>>) {
        let (asks, rx) = mpsc::channel(64);
        (Arc::new(Self { counters: DashMap::new(), asks }), rx)
    }

    pub fn counter(&self, policy: &BudgetPolicy, subject: &Arc<str>) -> Arc<Counter> {
        let c = self
            .counters
            .entry((Arc::clone(&policy.id), Arc::clone(subject)))
            .or_insert_with(|| Arc::new(Counter::new(policy)))
            .clone();
        c.budget.store(policy.limit, Ordering::Relaxed);
        c.route_limit.store(policy.route_limit, Ordering::Relaxed);
        c
    }

    /// A counter whose global total is older than [`SYNC_INTERVAL`] asks the
    /// ledger again before the next decision and returns itself so the caller
    /// can wait (bounded) for the answer. A busy counter syncs every interval
    /// anyway; this catches the pod that has not spent for this subject
    /// lately while other pods have, whose view would otherwise stay stale
    /// until its own next spend and let requests past a spent budget.
    pub fn refresh_if_stale(&self, policy: &BudgetPolicy, subject: &Arc<str>, now_micros: u64) -> Option<Arc<Counter>> {
        let counter = self.counter(policy, subject);
        if !counter.synced.load(Ordering::Relaxed) {
            return None; // the cold path asks and waits already
        }
        let age = now_micros.saturating_sub(counter.synced_at.load(Ordering::Relaxed));
        if age < SYNC_INTERVAL.as_micros() as u64 {
            return None;
        }
        self.ask(&policy.id, subject, &counter);
        Some(counter)
    }

    /// Decide for one request that will cost about `estimate` tokens.
    pub fn check(&self, policy: &BudgetPolicy, subject: &Arc<str>, estimate: u64, now_micros: u64) -> Verdict {
        let counter = self.counter(policy, subject);
        let window_end = counter.window_end.load(Ordering::Relaxed);
        if window_end != 0 && window_end <= now_micros {
            counter.roll_over();
        }
        if !counter.synced.load(Ordering::Relaxed) {
            self.ask(&policy.id, subject, &counter);
            return Verdict::Unknown;
        }
        let unanswered = now_micros.saturating_sub(counter.synced_at.load(Ordering::Relaxed));
        if !counter.fail_open && unanswered > CLOSED_STALE.as_micros() as u64 {
            self.ask(&policy.id, subject, &counter);
            return Verdict::Unknown;
        }
        let remaining = counter.remaining();
        if remaining <= 0 || remaining < estimate as i64 {
            let end = counter.window_end.load(Ordering::Relaxed);
            return Verdict::Exhausted { retry_after_secs: end.saturating_sub(now_micros).div_ceil(1_000_000).max(1), remaining, needed: estimate };
        }
        counter.reserved.fetch_add(estimate, Ordering::Relaxed);
        // Sync at once when a lot has piled up since the last one.
        if counter.unsynced_spent.load(Ordering::Relaxed) * URGENT_SYNC_SHARE > policy.limit {
            self.ask(&policy.id, subject, &counter);
        }
        Verdict::Allow(Reservation { counter, estimate, settled: AtomicBool::new(false) })
    }

    fn ask(&self, policy_id: &Arc<str>, subject: &Arc<str>, counter: &Arc<Counter>) {
        if let Some(ask) = Self::claim(policy_id, subject, counter) {
            self.send(vec![ask]);
        }
    }

    /// A sync request for `counter`, unless one is in flight already.
    fn claim(policy_id: &Arc<str>, subject: &Arc<str>, counter: &Arc<Counter>) -> Option<SyncAsk> {
        (!counter.syncing.swap(true, Ordering::Relaxed)).then(|| SyncAsk { policy_id: Arc::clone(policy_id), subject: Arc::clone(subject), counter: Arc::clone(counter) })
    }

    fn send(&self, asks: Vec<SyncAsk>) {
        if let Err(e) = self.asks.try_send(asks) {
            // The queue is full: these go with a later tick.
            for ask in e.into_inner() {
                ask.counter.syncing.store(false, Ordering::Relaxed);
            }
        }
    }

    /// Queue one sync of every counter with unsynced spend, in-flight
    /// reservations or a window that ended, and drop counters no request
    /// holds whose window closed with nothing left to sync, or that the
    /// ledger has not answered for [`NEVER_ANSWERED`].
    fn sync_all(&self, now_micros: u64) {
        self.counters.retain(|(policy, subject), c| {
            // The map's own reference is the only one: no request holds it.
            // Requests get counters through the map under this shard's lock,
            // so none can pick this one up while it is being dropped.
            if Arc::strong_count(c) > 1 || c.reserved.load(Ordering::Relaxed) > 0 || c.syncing.load(Ordering::Relaxed) {
                return true;
            }
            let end = c.window_end.load(Ordering::Relaxed);
            let unsynced = c.unsynced_spent.load(Ordering::Relaxed);
            if end != 0 {
                return !(end <= now_micros && unsynced == 0);
            }
            let age = now_micros.saturating_sub(c.created_at.load(Ordering::Relaxed));
            if age <= NEVER_ANSWERED.as_micros() as u64 {
                return true;
            }
            if unsynced > 0 {
                log::warn!("dropping budget counter {policy}/{subject}: the ledger has not answered for it in {} s; {unsynced} unsynced spend is not counted", NEVER_ANSWERED.as_secs());
            }
            false
        });
        let mut due = Vec::new();
        for entry in self.counters.iter() {
            let counter = entry.value();
            let end = counter.window_end.load(Ordering::Relaxed);
            let stale = end != 0 && end <= now_micros;
            if stale || counter.unsynced_spent.load(Ordering::Relaxed) > 0 || counter.reserved.load(Ordering::Relaxed) > 0 {
                let (policy_id, subject) = entry.key();
                due.extend(Self::claim(policy_id, subject, counter));
            }
        }
        if !due.is_empty() {
            self.send(due);
        }
    }
}

/// The reply a spent budget answers with, in the client's dialect: 429 for
/// LLM clients; for MCP a JSON-RPC error on 200 echoing the request's `id`
/// (`request_id`, JSON text), because a non-2xx inside a session makes
/// clients drop the session. Both carry `Retry-After` and the remaining
/// header for the unit.
pub fn exhausted_reply(dialect: Dialect, unit: Unit, retry_after_secs: u64, remaining: i64, needed: u64, request_id: Option<&str>) -> Reply {
    let noun = unit.noun();
    let message = if remaining <= 0 {
        format!("{noun} budget for this window is exhausted")
    } else {
        format!("{noun} budget cannot cover this request: about {needed} {noun}s needed, {remaining} remaining in this window")
    };
    let (status, body) = match dialect {
        Dialect::Anthropic => (429, format!(r#"{{"type":"error","error":{{"type":"rate_limit_error","message":"{message}"}}}}"#)),
        Dialect::OpenAi => (429, format!(r#"{{"error":{{"message":"{message}","type":"insufficient_quota","code":"insufficient_quota"}}}}"#)),
        Dialect::Mcp => (200, super::mcp::error_body(request_id, super::mcp::CODE_BUDGET_EXHAUSTED, &message)),
    };
    Reply::json(status, body)
        .with_header(http::header::RETRY_AFTER, http::HeaderValue::from(retry_after_secs))
        .with_header(remaining_header(unit).clone(), http::HeaderValue::from(remaining.max(0)))
}

/// Response header carrying the subject's remaining tokens in the window.
pub static TOKENS_REMAINING_HEADER: http::HeaderName = http::HeaderName::from_static("x-portus-tokens-remaining");
/// Response header carrying the subject's remaining calls in the window.
pub static CALLS_REMAINING_HEADER: http::HeaderName = http::HeaderName::from_static("x-portus-calls-remaining");

pub fn remaining_header(unit: Unit) -> &'static http::HeaderName {
    match unit {
        Unit::Tokens => &TOKENS_REMAINING_HEADER,
        Unit::Calls => &CALLS_REMAINING_HEADER,
    }
}

pub fn now_micros() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_micros() as u64).unwrap_or(0)
}

async fn tick_loop(budgets: Arc<Budgets>) {
    let mut tick = tokio::time::interval(SYNC_INTERVAL);
    loop {
        tick.tick().await;
        budgets.sync_all(now_micros());
    }
}

/// Send every queued sync request in as few calls as the subject limit
/// allows: what a tick queued, plus any cold or urgent subjects with it.
/// A sync sent and not acknowledged: resent as it is, under the same id, so
/// the ledger applies it once whether or not the first try committed.
struct Unacked {
    id: String,
    asks: Vec<SyncAsk>,
    subjects: Vec<SpendSync>,
    window_ends: Vec<u64>,
}

impl Unacked {
    /// Leave out the subjects whose window has closed: their spend belongs to
    /// a window the ledger no longer counts.
    fn without_closed(mut self, now_micros: u64) -> Self {
        let keep: Vec<bool> = self.window_ends.iter().map(|end| now_micros < *end).collect();
        for (s, _) in self.subjects.iter().zip(&keep).filter(|(_, k)| !**k) {
            if s.spent_delta > 0 {
                log::warn!("dropping {} unsynced budget spend for {}/{}: its window closed before the ledger took it", s.spent_delta, s.policy, s.subject);
            }
        }
        let mut k = keep.iter();
        self.asks.retain(|_| *k.next().unwrap_or(&false));
        let mut k = keep.iter();
        self.subjects.retain(|_| *k.next().unwrap_or(&false));
        self.window_ends.retain(|end| now_micros < *end);
        self
    }
}

async fn sync_loop(addr: String, node: String, mut asks: mpsc::Receiver<Vec<SyncAsk>>, endpoint_for: super::ledger::EndpointFor) {
    let mut client: Option<BudgetClient<tonic::transport::Channel>> = None;
    let mut pending: Vec<SyncAsk> = Vec::new();
    let mut unacked: Option<Unacked> = None;
    // The random part keeps a restarted pod (same name, count from 0) from
    // repeating an id.
    let run: u64 = rand::random();
    let mut next_id: u64 = 0;
    loop {
        if unacked.is_none() {
            if pending.is_empty() {
                match asks.recv().await {
                    Some(first) => pending = first,
                    None => return,
                }
            }
            while pending.len() < MAX_SYNC_SUBJECTS {
                match asks.try_recv() {
                    Ok(more) => pending.extend(more),
                    Err(_) => break,
                }
            }
        }
        if client.is_none() {
            match endpoint_for(&addr) {
                Ok(endpoint) => match super::ledger::connect(endpoint, &addr).await {
                    Ok(channel) => client = Some(BudgetClient::new(channel)),
                    Err(e) => log::warn!("{e}; budgets not synced this tick"),
                },
                Err(e) => log::error!("ledger endpoint {addr} is invalid: {e}; budgets cannot sync"),
            }
        }
        let Some(c) = client.as_mut() else {
            if unacked.is_none() {
                for ask in pending.drain(..pending.len().min(MAX_SYNC_SUBJECTS)) {
                    ask.counter.sync_failed(0, u64::MAX, 0);
                }
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            continue;
        };
        let sync = match unacked.take() {
            Some(resend) => resend.without_closed(now_micros()),
            None => {
                let batch: Vec<SyncAsk> = pending.drain(..pending.len().min(MAX_SYNC_SUBJECTS)).collect();
                let sent_at = now_micros();
                let subjects = batch
                    .iter()
                    .map(|ask| SpendSync {
                        policy: ask.policy_id.to_string(),
                        subject: ask.subject.to_string(),
                        window: ask.counter.window().as_str().to_string(),
                        spent_delta: ask.counter.unsynced_spent.swap(0, Ordering::Relaxed),
                        limit: ask.counter.route_limit.load(Ordering::Relaxed),
                        unit: ask.counter.unit.as_str().to_string(),
                        per: ask.counter.per.as_str().to_string(),
                        fail_open: ask.counter.fail_open,
                        subject_limit: ask.counter.budget.load(Ordering::Relaxed),
                    })
                    .collect();
                let window_ends = batch.iter().map(|ask| ask.counter.window().end_of(sent_at)).collect();
                next_id += 1;
                Unacked { id: format!("{run:016x}-{next_id}"), asks: batch, subjects, window_ends }
            }
        };
        if sync.asks.is_empty() {
            continue;
        }
        let request = SyncBatch { node: node.clone(), subjects: sync.subjects.clone(), sync_id: sync.id.clone() };
        let result = super::ledger::within(c.sync_all(super::ledger::with_grant(request))).await;
        let now = now_micros();
        match result {
            Ok(resp) => {
                let totals = resp.into_inner().totals;
                for (i, ((ask, s), end)) in sync.asks.iter().zip(&sync.subjects).zip(&sync.window_ends).enumerate() {
                    match totals.get(i).filter(|t| t.window_end_unix_micros > 0) {
                        Some(t) => ask.counter.apply_sync(t.spent_total, t.window_end_unix_micros),
                        None => {
                            log::warn!("the ledger did not take the budget sync for {}/{}", ask.policy_id, ask.subject);
                            ask.counter.sync_failed(s.spent_delta, *end, now);
                        }
                    }
                }
            }
            Err(e) => {
                log::warn!("budget sync of {} subjects failed: {e}; resending it", sync.asks.len());
                client = None;
                // The ledger may have applied it: the delta stays with the
                // resend, not back in the counter.
                for (ask, end) in sync.asks.iter().zip(&sync.window_ends) {
                    ask.counter.sync_failed(0, *end, now);
                }
                unacked = Some(sync);
            }
        }
    }
}

// Howard Hinnant's civil date algorithms, days since 1970-01-01.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_789_673_548_000_000; // 2026-09-17T19:32:28Z

    fn policy(tokens: u64) -> BudgetPolicy {
        BudgetPolicy { id: Arc::from("llm/hourly"), limit: tokens, route_limit: tokens, unit: Unit::Tokens, window: Window::Hourly, per: Scope::Key, fail_open: true, fallback: None }
    }

    fn calls(limit: u64) -> BudgetPolicy {
        BudgetPolicy { id: Arc::from("mcp/hourly"), limit, route_limit: limit, unit: Unit::Calls, window: Window::Hourly, per: Scope::Key, fail_open: true, fallback: None }
    }

    #[test]
    fn a_counter_not_heard_from_for_a_sync_interval_asks_before_deciding() {
        let (budgets, mut asks) = Budgets::detached();
        let p = calls(2);
        let subject: Arc<str> = Arc::from("k1");
        assert!(budgets.refresh_if_stale(&p, &subject, now_micros()).is_none(), "cold: the Unknown path asks");
        let c = budgets.counter(&p, &subject);
        c.apply_sync(0, Window::Hourly.end_of(now_micros()));
        assert!(budgets.refresh_if_stale(&p, &subject, now_micros()).is_none(), "just synced");
        let later = now_micros() + SYNC_INTERVAL.as_micros() as u64 + 1;
        let stale = budgets.refresh_if_stale(&p, &subject, later).expect("stale view refreshes");
        assert!(Arc::ptr_eq(&stale, &c));
        assert!(asks.try_recv().is_ok(), "a sync was asked for");
        assert!(budgets.refresh_if_stale(&p, &subject, later).is_some() && asks.try_recv().is_err(), "one sync in flight at a time");
        // What the refresh fixes: another pod spent both calls meanwhile.
        c.syncing.store(false, Ordering::Relaxed);
        c.apply_sync(2, Window::Hourly.end_of(now_micros()));
        assert!(matches!(budgets.check(&p, &subject, 1, now_micros()), Verdict::Exhausted { .. }));
    }

    #[test]
    fn a_key_override_applies_only_to_policies_of_its_unit() {
        // The 0.2.9 bug: one number was read as tokens and calls alike, so a
        // token budget quietly lifted a call cap.
        let tokens = policy(1_000);
        let mcp = calls(10);
        assert_eq!(tokens.for_key(5_000_000, 0).map(|p| p.limit), Some(5_000_000));
        assert!(mcp.for_key(5_000_000, 0).is_none(), "a token limit leaves the call cap alone");
        assert_eq!(mcp.for_key(5_000_000, 50).map(|p| p.limit), Some(50));
        assert!(tokens.for_key(0, 50).is_none(), "a call limit leaves the token budget alone");
    }

    #[test]
    fn a_fallback_rewrites_only_the_model() {
        let body = br#"{"model":"claude-opus-5","max_tokens":64,"messages":[{"role":"user","content":"model: keep me"}]}"#;
        let out: serde_json::Value = serde_json::from_slice(&rewrite_model(body, "claude-haiku-4-5").unwrap()).unwrap();
        assert_eq!(out["model"], "claude-haiku-4-5");
        assert_eq!((out["max_tokens"].as_u64(), out["messages"][0]["content"].as_str()), (Some(64), Some("model: keep me")));
        assert!(rewrite_model(b"[1]", "m").is_none() && rewrite_model(b"{", "m").is_none());
    }

    #[test]
    fn the_overflow_counter_is_its_own_policy_with_the_allowance_as_limit() {
        let p = BudgetPolicy { fallback: Some(Fallback { model: Arc::from("claude-haiku-4-5"), overflow_limit: 100 }), ..policy(1_000) };
        let o = p.overflow().expect("a fallback has an overflow");
        assert_eq!((o.id.as_ref(), o.limit, o.route_limit, o.unit, o.fallback.is_none()), ("llm/hourly#overflow", 100, 100, Unit::Tokens, true));
        assert!(policy(1_000).overflow().is_none());
        // The overflow counter is separate: the main one being spent does not touch it.
        let (budgets, _asks) = Budgets::detached();
        let subject: Arc<str> = Arc::from("k1");
        budgets.counter(&p, &subject).apply_sync(1_000, Window::Hourly.end_of(NOW));
        budgets.counter(&o, &subject).apply_sync(0, Window::Hourly.end_of(NOW));
        assert!(matches!(budgets.check(&p, &subject, 10, NOW), Verdict::Exhausted { .. }));
        assert!(matches!(budgets.check(&o, &subject, 10, NOW), Verdict::Allow(_)));
    }

    #[test]
    fn a_key_budget_replaces_the_route_limit_for_its_own_counters_only() {
        let route = policy(1_000);
        let mine = route.for_key(5_000, 0).expect("per Key takes the override");
        assert_eq!((mine.limit, mine.route_limit, mine.id.as_ref()), (5_000, 1_000, "llm/hourly"));
        assert!(route.for_key(0, 0).is_none(), "0 is no override");
        let per_user = BudgetPolicy { per: Scope::Subject, ..policy(1_000) };
        assert_eq!(per_user.for_key(20, 0).map(|p| p.limit), Some(20));
        let shared = BudgetPolicy { per: Scope::Tenant, ..policy(1_000) };
        assert!(shared.for_key(5_000, 0).is_none(), "a shared tenant counter is not resized by one key");
        assert!(BudgetPolicy { per: Scope::Route, ..policy(1_000) }.for_key(5_000, 0).is_none());
        // The counter follows the effective policy and remembers the route's.
        let (budgets, _asks) = Budgets::detached();
        let subject: Arc<str> = Arc::from("k1");
        let c = budgets.counter(&mine, &subject);
        c.apply_sync(4_500, Window::Hourly.end_of(NOW));
        assert_eq!(c.remaining(), 500);
        assert_eq!(c.route_limit.load(Ordering::Relaxed), 1_000);
    }

    #[test]
    fn a_call_budget_spends_one_per_request_whatever_the_response_carried() {
        let (budgets, _asks) = Budgets::detached();
        let p = calls(3);
        let subject: Arc<str> = Arc::from("k1");
        let c = budgets.counter(&p, &subject);
        c.apply_sync(0, Window::Hourly.end_of(NOW));
        assert_eq!(cost(Unit::Calls, Some(4096), 100_000), 1);
        assert_eq!(cost(Unit::Tokens, Some(4096), 100_000), 29_096);
        let Verdict::Allow(r1) = budgets.check(&p, &subject, 1, NOW) else { panic!("first call allowed") };
        r1.settle(Some(&tokens(1_000_000)));
        let Verdict::Allow(r2) = budgets.check(&p, &subject, 1, NOW) else { panic!("second call allowed") };
        drop(r2); // no response at all: still one call
        let Verdict::Allow(r3) = budgets.check(&p, &subject, 1, NOW) else { panic!("third call allowed") };
        r3.settle(None);
        match budgets.check(&p, &subject, 1, NOW) {
            Verdict::Exhausted { remaining, needed, .. } => assert_eq!((remaining, needed), (0, 1)),
            other => panic!("fourth call must be refused: {other:?}"),
        }
        assert_eq!(c.remaining(), 0);
    }

    #[test]
    fn an_mcp_budget_refusal_is_a_json_rpc_error_on_200_with_the_request_id() {
        let r = exhausted_reply(Dialect::Mcp, Unit::Calls, 30, 0, 1, Some("\"req-7\""));
        assert_eq!(r.status, 200);
        assert_eq!(std::str::from_utf8(&r.body).unwrap(), r#"{"jsonrpc":"2.0","id":"req-7","error":{"code":-32003,"message":"call budget for this window is exhausted"}}"#);
        assert!(r.headers.iter().any(|(n, v)| n == http::header::RETRY_AFTER && v == "30"));
        assert!(r.headers.iter().any(|(n, v)| *n == CALLS_REMAINING_HEADER && v == "0"));
        assert_eq!(remaining_header(Unit::Tokens).as_str(), "x-portus-tokens-remaining");
        assert_eq!(Unit::parse("CALLS"), Some(Unit::Calls));
        assert_eq!(Unit::parse(""), Some(Unit::Tokens), "routes compiled before units existed are token budgets");
    }

    fn tokens(n: u32) -> Tokens {
        Tokens { input: n, output: 0, cache_read: 0, cache_creation: 0 }
    }

    #[test]
    fn windows_end_on_utc_boundaries() {
        assert_eq!(Window::Hourly.end_of(NOW), 1_789_675_200_000_000, "20:00Z");
        assert_eq!(Window::Daily.end_of(NOW), 1_789_689_600_000_000, "2026-09-18T00:00Z");
        assert_eq!(Window::Monthly.end_of(NOW), 1_790_812_800_000_000, "2026-10-01T00:00Z");
        let dec = 1_797_000_000_000_000u64; // 2026-12-11
        assert_eq!(Window::Monthly.end_of(dec), (days_from_civil(2027, 1, 1) as u64) * 86_400_000_000);
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }

    #[test]
    fn estimates_use_max_tokens_and_a_quarter_of_the_bytes() {
        assert_eq!(estimate(Some(1024), 4000), 2024);
        assert_eq!(estimate(None, 4000), 1000);
        assert_eq!(estimate(None, 3), 0);
    }

    #[tokio::test]
    async fn a_cold_subject_is_unknown_until_the_first_sync_then_spends_locally() {
        let (budgets, mut asks) = Budgets::detached();
        let p = policy(10_000);
        let subject: Arc<str> = Arc::from("key-1");
        assert_eq!(budgets.check(&p, &subject, 100, NOW), Verdict::Unknown);
        assert_eq!(budgets.check(&p, &subject, 100, NOW), Verdict::Unknown, "still cold");
        let ask = asks.try_recv().unwrap().remove(0);
        assert!(asks.try_recv().is_err(), "one sync in flight at a time");
        // The ledger says 9 000 already spent globally this window.
        ask.counter.apply_sync(9_000, Window::Hourly.end_of(NOW));

        let Verdict::Allow(r1) = budgets.check(&p, &subject, 600, NOW) else { panic!("fits: 1 000 left") };
        assert_eq!(r1.remaining(), 400, "the estimate is reserved");
        assert!(matches!(budgets.check(&p, &subject, 500, NOW), Verdict::Exhausted { remaining: 400, needed: 500, .. }), "500 does not fit in 400");
        let Verdict::Allow(r2) = budgets.check(&p, &subject, 300, NOW) else { panic!("300 fits") };
        assert_eq!(r2.remaining(), 100);
        // Real usage replaces the estimates: r1 cost 250, r2 cost 700 (over its estimate).
        r1.settle(Some(&tokens(250)));
        assert_eq!(r2.remaining(), 10_000 - 9_000 - 250 - 300);
        r2.settle(Some(&tokens(700)));
        let counter = budgets.counter(&p, &subject);
        assert_eq!(counter.remaining(), 50);
        assert_eq!(counter.unsynced_spent.load(Ordering::Relaxed), 950);
        assert_eq!(counter.reserved.load(Ordering::Relaxed), 0);
        // Dropping an unsettled reservation costs nothing.
        let Verdict::Allow(r3) = budgets.check(&p, &subject, 40, NOW) else { panic!() };
        drop(r3);
        assert_eq!(counter.remaining(), 50);
    }

    #[tokio::test]
    async fn syncs_ship_the_delta_and_take_back_the_global_total() {
        let (budgets, mut asks) = Budgets::detached();
        let p = policy(1_000_000);
        let subject: Arc<str> = Arc::from("key-2");
        budgets.check(&p, &subject, 10, NOW);
        asks.try_recv().unwrap().remove(0).counter.apply_sync(0, Window::Hourly.end_of(NOW));
        let Verdict::Allow(r) = budgets.check(&p, &subject, 10, NOW) else { panic!() };
        r.settle(Some(&tokens(5_000)));
        let counter = budgets.counter(&p, &subject);
        assert_eq!(counter.remaining(), 995_000);

        // The tick finds unsynced spend and queues a sync.
        budgets.sync_all(NOW);
        let ask = asks.try_recv().unwrap().remove(0);
        let delta = ask.counter.unsynced_spent.swap(0, Ordering::Relaxed);
        assert_eq!(delta, 5_000);
        // Meanwhile another pod spent 20 000; the ledger's total includes our delta.
        ask.counter.apply_sync(25_000, Window::Hourly.end_of(NOW));
        assert_eq!(counter.remaining(), 975_000, "global view replaces the local delta, nothing counted twice");
        assert!(asks.try_recv().is_err());

        // A failed sync puts the delta back for the next attempt.
        let Verdict::Allow(r) = budgets.check(&p, &subject, 10, NOW) else { panic!() };
        r.settle(Some(&tokens(100)));
        budgets.sync_all(NOW);
        let ask = asks.try_recv().unwrap().remove(0);
        let delta = ask.counter.unsynced_spent.swap(0, Ordering::Relaxed);
        ask.counter.sync_failed(delta, Window::Hourly.end_of(NOW), NOW);
        assert_eq!(counter.unsynced_spent.load(Ordering::Relaxed), 100);
        assert_eq!(counter.remaining(), 974_900);
    }

    #[tokio::test]
    async fn heavy_local_spend_syncs_at_once_and_windows_roll_over_clean() {
        let (budgets, mut asks) = Budgets::detached();
        let p = policy(10_000);
        let subject: Arc<str> = Arc::from("key-3");
        budgets.check(&p, &subject, 10, NOW);
        asks.try_recv().unwrap().remove(0).counter.apply_sync(0, Window::Hourly.end_of(NOW));
        let Verdict::Allow(r) = budgets.check(&p, &subject, 10, NOW) else { panic!() };
        r.settle(Some(&tokens(500))); // 5 % of the budget unsynced: over the 1 % urgency line
        let Verdict::Allow(_r) = budgets.check(&p, &subject, 10, NOW) else { panic!() };
        assert!(asks.try_recv().is_ok(), "an urgent sync was queued by the next check");

        // The window ends: figures reset, the subject is cold again.
        let later = Window::Hourly.end_of(NOW) + 1;
        assert_eq!(budgets.check(&p, &subject, 10, later), Verdict::Unknown);
        let counter = budgets.counter(&p, &subject);
        assert_eq!((counter.global_spent.load(Ordering::Relaxed), counter.unsynced_spent.load(Ordering::Relaxed)), (0, 0));
    }

    #[tokio::test]
    async fn a_cold_subject_can_wait_briefly_for_its_first_sync() {
        let (budgets, mut asks) = Budgets::detached();
        let p = policy(10_000);
        let subject: Arc<str> = Arc::from("key-4");
        assert_eq!(budgets.check(&p, &subject, 10, NOW), Verdict::Unknown);
        let ask = asks.try_recv().unwrap().remove(0);
        let counter = budgets.counter(&p, &subject);
        let waiter = Arc::clone(&counter);
        let waited = tokio::spawn(async move {
            let t = std::time::Instant::now();
            waiter.wait_for_sync(Duration::from_secs(5)).await;
            t.elapsed()
        });
        tokio::time::sleep(Duration::from_millis(30)).await;
        ask.counter.apply_sync(0, Window::Hourly.end_of(NOW));
        assert!(waited.await.unwrap() < Duration::from_secs(1), "woken by the sync, not the timeout");
        assert!(matches!(budgets.check(&p, &subject, 10, NOW), Verdict::Allow(_)));
    }

    /// A ledger that answers each subject with its own delta as the total,
    /// and records how many subjects every call carried.
    #[derive(Clone, Default)]
    struct FakeLedger {
        calls: Arc<std::sync::Mutex<Vec<usize>>>,
    }

    #[tonic::async_trait]
    impl portus_types::proto::portus::ledger::v1::budget_server::Budget for FakeLedger {
        async fn sync_all(&self, request: tonic::Request<SyncBatch>) -> Result<tonic::Response<portus_types::proto::portus::ledger::v1::SyncBatchResponse>, tonic::Status> {
            use portus_types::proto::portus::ledger::v1::{SpendTotal, SyncBatchResponse};
            let batch = request.into_inner();
            self.calls.lock().unwrap().push(batch.subjects.len());
            let end = Window::Hourly.end_of(now_micros());
            let totals = batch.subjects.iter().map(|s| SpendTotal { spent_total: s.spent_delta, window_end_unix_micros: end }).collect();
            Ok(tonic::Response::new(SyncBatchResponse { totals }))
        }

        async fn declare(
            &self,
            _: tonic::Request<portus_types::proto::portus::ledger::v1::PolicyDeclaration>,
        ) -> Result<tonic::Response<portus_types::proto::portus::ledger::v1::DeclareAck>, tonic::Status> {
            Ok(tonic::Response::new(Default::default()))
        }
    }

    /// A ledger that takes connections and never speaks (a frozen replica):
    /// its address and the connections it has taken.
    async fn black_hole() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&taken);
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((socket, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::Relaxed);
                held.push(socket);
            }
        });
        (addr, taken)
    }

    /// A ledger that completes the handshake and never answers a call.
    struct Silent;

    #[tonic::async_trait]
    impl portus_types::proto::portus::ledger::v1::budget_server::Budget for Silent {
        async fn sync_all(&self, _: tonic::Request<SyncBatch>) -> Result<tonic::Response<portus_types::proto::portus::ledger::v1::SyncBatchResponse>, tonic::Status> {
            std::future::pending().await
        }

        async fn declare(
            &self,
            _: tonic::Request<portus_types::proto::portus::ledger::v1::PolicyDeclaration>,
        ) -> Result<tonic::Response<portus_types::proto::portus::ledger::v1::DeclareAck>, tonic::Status> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn a_frozen_ledger_holds_a_budget_sync_no_longer_than_the_deadline() {
        let silent = {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap().to_string();
            let server = portus_types::proto::portus::ledger::v1::budget_server::BudgetServer::new(Silent);
            tokio::spawn(tonic::transport::Server::builder().add_service(server).serve_with_incoming(crate::test_support::ledger::incoming(listener)));
            addr
        };
        for (case, addr) in [("no handshake", black_hole().await.0), ("no answer", silent)] {
            let budgets = Budgets::start_with(addr, "pod".into(), crate::test_support::ledger::endpoint);
            let p = policy(1_000);
            let subject: Arc<str> = Arc::from("key-1");
            assert_eq!(budgets.check(&p, &subject, 10, now_micros()), Verdict::Unknown);
            let counter = budgets.counter(&p, &subject);
            let t = std::time::Instant::now();
            counter.wait_for_sync(Duration::from_secs(10)).await;
            let held = t.elapsed();
            assert!(held < super::super::ledger::RPC_DEADLINE + Duration::from_millis(500), "{case}: the sync loop was held {held:?}");
        }
    }

    #[test]
    fn a_failed_delta_is_put_back_only_while_its_window_is_open() {
        let (budgets, _asks) = Budgets::detached();
        let p = policy(1_000);
        let end = Window::Hourly.end_of(NOW);
        // (now, the delta is put back)
        for (now, kept) in [(end - 1, true), (end, false), (end + 3_600_000_000, false)] {
            let counter = budgets.counter(&p, &Arc::from(format!("key-{now}")));
            counter.sync_failed(10, end, now);
            assert_eq!(counter.unsynced_spent.load(Ordering::Relaxed), if kept { 10 } else { 0 }, "now {now}, window end {end}");
        }
    }

    /// Real time: the fake ledger answers over a real socket, which paused
    /// time would race (the sync deadline fires while the bytes are in flight).
    #[tokio::test]
    async fn every_subject_due_on_a_tick_is_synced_in_one_call() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let ledger = FakeLedger::default();
        let server = portus_types::proto::portus::ledger::v1::budget_server::BudgetServer::new(ledger.clone());
        tokio::spawn(tonic::transport::Server::builder().add_service(server).serve_with_incoming(crate::test_support::ledger::incoming(listener)));
        let budgets = Budgets::start_with(addr, "pod".into(), crate::test_support::ledger::endpoint);
        let p = policy(1_000_000);
        let now = now_micros();
        let subjects: Vec<Arc<str>> = (0..50).map(|i| Arc::from(format!("key-{i}"))).collect();
        // No await until every subject has spent: on this one-thread runtime
        // the tick cannot run halfway through.
        for s in &subjects {
            budgets.counter(&p, s).apply_sync(0, Window::Hourly.end_of(now));
            let Verdict::Allow(r) = budgets.check(&p, s, 10, now) else { panic!("{s} has budget") };
            r.settle(Some(&tokens(7)));
        }
        let applied = || subjects.iter().all(|s| budgets.counter(&p, s).remaining() == 1_000_000 - 7);
        assert!(crate::test_support::eventually_async(Duration::from_secs(10), applied).await, "every subject's total applied within 10 s");
        // One more tick, which must find nothing to sync.
        tokio::time::sleep(SYNC_INTERVAL + Duration::from_millis(200)).await;
        assert_eq!(*ledger.calls.lock().unwrap(), vec![50], "one call carrying all 50 subjects, and none once nothing is left to sync");
        assert!(subjects.iter().all(|s| budgets.counter(&p, s).remaining() == 1_000_000 - 7), "every total was applied");
    }

    /// A ledger that applies each sync id once, and loses the acknowledgement
    /// of the first sync after applying it. Records (sync id, delta) per call.
    #[derive(Clone, Default)]
    struct LosesFirstAck {
        sent: Arc<std::sync::Mutex<Vec<(String, u64)>>>,
        applied: Arc<std::sync::Mutex<(std::collections::HashSet<String>, u64)>>,
    }

    #[tonic::async_trait]
    impl portus_types::proto::portus::ledger::v1::budget_server::Budget for LosesFirstAck {
        async fn sync_all(&self, request: tonic::Request<SyncBatch>) -> Result<tonic::Response<portus_types::proto::portus::ledger::v1::SyncBatchResponse>, tonic::Status> {
            use portus_types::proto::portus::ledger::v1::{SpendTotal, SyncBatchResponse};
            let batch = request.into_inner();
            let delta: u64 = batch.subjects.iter().map(|s| s.spent_delta).sum();
            let calls = {
                let mut sent = self.sent.lock().unwrap();
                sent.push((batch.sync_id.clone(), delta));
                sent.len()
            };
            let total = {
                let mut applied = self.applied.lock().unwrap();
                if batch.sync_id.is_empty() || applied.0.insert(batch.sync_id.clone()) {
                    applied.1 += delta;
                }
                applied.1
            };
            if calls == 1 {
                return Err(tonic::Status::unavailable("acknowledgement lost after commit"));
            }
            let end = Window::Hourly.end_of(now_micros());
            let totals = batch.subjects.iter().map(|_| SpendTotal { spent_total: total, window_end_unix_micros: end }).collect();
            Ok(tonic::Response::new(SyncBatchResponse { totals }))
        }

        async fn declare(
            &self,
            _: tonic::Request<portus_types::proto::portus::ledger::v1::PolicyDeclaration>,
        ) -> Result<tonic::Response<portus_types::proto::portus::ledger::v1::DeclareAck>, tonic::Status> {
            Ok(tonic::Response::new(Default::default()))
        }
    }

    #[test]
    fn a_resend_leaves_out_subjects_whose_window_closed() {
        let (budgets, _asks) = Budgets::detached();
        let p = policy(1_000);
        let ask = |key: &str| SyncAsk { policy_id: Arc::from("llm/p"), subject: Arc::from(key), counter: budgets.counter(&p, &Arc::from(key)) };
        let sync = |key: &str| SpendSync { subject: key.to_string(), spent_delta: 10, ..Default::default() };
        let end = Window::Hourly.end_of(NOW);
        let unacked = Unacked { id: "s1".into(), asks: vec![ask("open"), ask("closed")], subjects: vec![sync("open"), sync("closed")], window_ends: vec![end + 3_600_000_000, end] };
        let resend = unacked.without_closed(end);
        assert_eq!(resend.id, "s1");
        assert_eq!(resend.subjects.iter().map(|s| s.subject.as_str()).collect::<Vec<_>>(), vec!["open"]);
        assert_eq!((resend.asks.len(), resend.window_ends.len()), (1, 1));
        assert_eq!(&*resend.asks[0].subject, "open");
    }

    /// Real time: the fake ledger answers over a real socket, which paused
    /// time would race (the sync deadline fires while the bytes are in flight).
    #[tokio::test]
    async fn a_sync_resent_after_a_lost_acknowledgement_is_counted_once() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let ledger = LosesFirstAck::default();
        let server = portus_types::proto::portus::ledger::v1::budget_server::BudgetServer::new(ledger.clone());
        tokio::spawn(tonic::transport::Server::builder().add_service(server).serve_with_incoming(crate::test_support::ledger::incoming(listener)));
        let budgets = Budgets::start_with(addr, "pod".into(), crate::test_support::ledger::endpoint);
        let p = policy(1_000);
        let subject: Arc<str> = Arc::from("key-1");
        let now = now_micros();
        budgets.counter(&p, &subject).apply_sync(0, Window::Hourly.end_of(now));
        let Verdict::Allow(r) = budgets.check(&p, &subject, 10, now) else { panic!("within budget") };
        r.settle(Some(&tokens(7)));
        let counter = budgets.counter(&p, &subject);
        assert!(
            crate::test_support::eventually_async(Duration::from_secs(10), || ledger.sent.lock().unwrap().len() >= 2 && counter.remaining() == 1_000 - 7).await,
            "sent, resent and applied within 10 s"
        );
        let sent = ledger.sent.lock().unwrap().clone();
        assert!(sent.len() >= 2, "sent, then resent: {sent:?}");
        assert!(!sent[0].0.is_empty() && sent[0] == sent[1], "the resend is the same sync: {sent:?}");
        assert_eq!(ledger.applied.lock().unwrap().1, 7, "spent once: {sent:?}");
        assert_eq!(budgets.counter(&p, &subject).remaining(), 1_000 - 7);
    }

    #[test]
    fn under_closed_a_counter_the_ledger_has_not_answered_for_five_seconds_stops_deciding_locally() {
        // (fail_open, seconds since the last answer, verdict is Allow)
        let cases = [(false, 4, true), (false, 6, false), (true, 6, true), (true, 600, true)];
        for (fail_open, since, allowed) in cases {
            let (budgets, mut asks) = Budgets::detached();
            let p = BudgetPolicy { fail_open, ..policy(1_000) };
            let subject: Arc<str> = Arc::from("k");
            budgets.check(&p, &subject, 10, NOW);
            let c = asks.try_recv().unwrap().remove(0).counter;
            c.apply_sync(0, Window::Hourly.end_of(NOW));
            c.synced_at.store(NOW - since * 1_000_000, Ordering::Relaxed);
            let v = budgets.check(&p, &subject, 10, NOW);
            assert_eq!(matches!(v, Verdict::Allow(_)), allowed, "fail_open {fail_open}, {since} s since the last answer: {v:?}");
            if !allowed {
                assert_eq!(v, Verdict::Unknown, "refused as ledger-unavailable, and a sync is asked for");
                assert!(asks.try_recv().is_ok());
            }
        }
    }

    #[tokio::test]
    async fn spend_settled_while_a_sync_is_in_flight_is_not_lost() {
        // The 300-token key on k3d served 465: each request settled during a
        // sync was subtracted a second time when the sync came back.
        let (budgets, mut asks) = Budgets::detached();
        let p = policy(300);
        let subject: Arc<str> = Arc::from("key-3");
        budgets.check(&p, &subject, 10, NOW);
        asks.try_recv().unwrap().remove(0).counter.apply_sync(0, Window::Hourly.end_of(NOW));
        let counter = budgets.counter(&p, &subject);
        let mut served = 0;
        let mut ledger_total = 0;
        loop {
            let Verdict::Allow(r) = budgets.check(&p, &subject, 20, NOW) else { break };
            // A sync is in flight: it took the delta so far ...
            let delta = counter.unsynced_spent.swap(0, Ordering::Relaxed);
            // ... the request settles meanwhile ...
            r.settle(Some(&tokens(15)));
            served += 15;
            // ... and the ledger answers with the delta it was sent.
            ledger_total += delta;
            counter.apply_sync(ledger_total, Window::Hourly.end_of(NOW));
            while asks.try_recv().is_ok() {}
            assert!(served <= 300, "served {served} tokens against a budget of 300");
        }
        assert_eq!(counter.remaining(), 300 - served as i64, "every settled token is counted");
    }

    #[test]
    fn counters_are_dropped_when_their_window_closed_or_the_ledger_never_answered_but_never_while_a_request_holds_one() {
        let (budgets, mut asks) = Budgets::detached();
        let p = policy(1_000);
        let (end, later) = (Window::Hourly.end_of(NOW), Window::Hourly.end_of(NOW) + 1);
        let ago = |secs: u64| later - secs * 1_000_000;
        // (subject, window end its figures are for (0: never answered), created, unsynced, reserved, held by a request, kept)
        let cases: [(&str, u64, u64, u64, u64, bool, bool); 9] = [
            ("closed-idle", end, ago(3600), 0, 0, false, false),
            ("closed-held", end, ago(3600), 0, 0, true, true),
            ("closed-unsynced", end, ago(3600), 5, 0, false, true),
            ("closed-reserved", end, ago(3600), 0, 5, false, true),
            ("open", Window::Hourly.end_of(later), ago(3600), 0, 0, false, true),
            ("never-answered-recent", 0, ago(60), 5, 0, false, true),
            ("never-answered-old", 0, ago(NEVER_ANSWERED.as_secs() + 1), 5, 0, false, false),
            ("never-answered-old-held", 0, ago(NEVER_ANSWERED.as_secs() + 1), 0, 0, true, true),
            ("never-answered-old-reserved", 0, ago(NEVER_ANSWERED.as_secs() + 1), 0, 5, false, true),
        ];
        let mut held = Vec::new();
        for (subject, window_end, created, unsynced, reserved, hold, _) in cases {
            let c = budgets.counter(&p, &Arc::from(subject));
            if window_end > 0 {
                c.apply_sync(10, window_end);
            }
            c.created_at.store(created, Ordering::Relaxed);
            c.unsynced_spent.store(unsynced, Ordering::Relaxed);
            c.reserved.store(reserved, Ordering::Relaxed);
            if hold {
                held.push(c);
            }
        }
        budgets.sync_all(later);
        for (subject, .., kept) in cases {
            assert_eq!(budgets.counters.contains_key(&(Arc::clone(&p.id), Arc::from(subject))), kept, "{subject}");
        }
        assert_eq!(asks.try_recv().unwrap().len(), 5, "the closed counters still held or with something to sync, and the kept unanswered ones with spend, in one request");
        assert!(asks.try_recv().is_err());
        drop(held);
    }

    #[test]
    fn the_429_names_the_reset_and_the_remaining_tokens() {
        let r = exhausted_reply(Dialect::Anthropic, Unit::Tokens, 90, 12, 500, None);
        assert_eq!(r.status, 429);
        assert!(r.headers.iter().any(|(n, v)| n == http::header::RETRY_AFTER && v == "90"));
        assert!(r.headers.iter().any(|(n, v)| *n == TOKENS_REMAINING_HEADER && v == "12"));
        assert!(std::str::from_utf8(&r.body).unwrap().contains("rate_limit_error"));
        assert!(std::str::from_utf8(&r.body).unwrap().contains("about 500 tokens needed, 12 remaining"));
        assert!(r.headers.iter().any(|(n, v)| n == http::header::CONTENT_LENGTH && v == r.body.len().to_string().as_str()));
        assert!(std::str::from_utf8(&exhausted_reply(Dialect::OpenAi, Unit::Tokens, 1, -5, 10, None).body).unwrap().contains("is exhausted"));
    }
}
