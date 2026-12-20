//! Shutdown timing: on SIGTERM report unready at once, keep accepting for the
//! drain delay (kube-proxy and load balancers take a few seconds to drop the
//! endpoint, and connections refused in that window fail), then close the
//! listening sockets and give requests and L4 sessions in flight up to the
//! drain limit.

use std::future::Future;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use log::{error, info};
use portus_dataplane_core::l4_proxy::L4Drain;
use portus_dataplane_core::readiness::Readiness;
use portus_types::drain::{DELAY_SECONDS, DRAIN_SECONDS, TERMINATION_GRACE_SECONDS};
use rama::graceful::Shutdown;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainSettings {
    pub delay: Duration,
    pub drain: Duration,
}

impl DrainSettings {
    /// `PORTUS_DRAIN_DELAY_SECONDS`, `PORTUS_DRAIN_SECONDS` and
    /// `PORTUS_TERMINATION_GRACE_SECONDS` (the pod's grace period) from the
    /// environment, or an error that names the variable to fix.
    pub fn from_env() -> Result<Self, String> {
        let var = |name: &str| match std::env::var(name) {
            Ok(v) => Ok(Some(v)),
            Err(std::env::VarError::NotPresent) => Ok(None),
            Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name} is not valid UTF-8")),
        };
        Self::parse(
            var("PORTUS_DRAIN_DELAY_SECONDS")?.as_deref(),
            var("PORTUS_DRAIN_SECONDS")?.as_deref(),
            var("PORTUS_TERMINATION_GRACE_SECONDS")?.as_deref(),
        )
    }

    fn parse(delay: Option<&str>, drain: Option<&str>, grace: Option<&str>) -> Result<Self, String> {
        let secs = |name: &str, value: Option<&str>, default: u64| match value {
            None => Ok(default),
            Some(v) => v.trim().parse::<u64>().map_err(|e| format!("{name}={v:?} is not a whole number of seconds ({e})")),
        };
        let delay = secs("PORTUS_DRAIN_DELAY_SECONDS", delay, DELAY_SECONDS)?;
        let drain = secs("PORTUS_DRAIN_SECONDS", drain, DRAIN_SECONDS)?;
        let grace = secs("PORTUS_TERMINATION_GRACE_SECONDS", grace, TERMINATION_GRACE_SECONDS)?;
        // The kubelet kills the process at the end of the grace period, so a
        // drain that does not end before it would cut requests off.
        if delay.saturating_add(drain) >= grace {
            return Err(format!(
                "PORTUS_DRAIN_DELAY_SECONDS ({delay}) + PORTUS_DRAIN_SECONDS ({drain}) must be less than the pod's \
                 termination grace period ({grace} s, PORTUS_TERMINATION_GRACE_SECONDS): lower them, or raise \
                 terminationGracePeriodSeconds and PORTUS_TERMINATION_GRACE_SECONDS together"
            ));
        }
        Ok(Self { delay: Duration::from_secs(delay), drain: Duration::from_secs(drain) })
    }
}

/// Resolves on `os` (SIGTERM/SIGINT) or when the controller refuses this data
/// plane, which it records in `refusal` so the process exits 1 after the same
/// drain. A refusal channel closed without a reason (standalone mode) never
/// fires.
pub async fn stop_signal(os: impl Future, refused: tokio::sync::oneshot::Receiver<String>, refusal: Arc<OnceLock<String>>) {
    let refused = async {
        match refused.await {
            Ok(reason) => reason,
            Err(_) => std::future::pending().await,
        }
    };
    tokio::select! {
        _ = os => {}
        reason = refused => {
            error!("{reason}: draining, then exiting 1");
            let _ = refusal.set(reason);
        }
    }
}

/// The process's shutdown: `signal` makes `readiness` report unready at once;
/// after `delay` the shutdown guards are cancelled (the stack stops taking
/// connections) and the listener manager closes its listening sockets. The
/// drain then also waits for the L4 sessions in flight.
pub fn graceful_shutdown(signal: impl Future + Send + 'static, delay: Duration, readiness: Arc<Readiness>, l4: L4Drain) -> Shutdown {
    let shutdown = Shutdown::builder().with_signal(signal).with_delay(delay).build();
    let signalled = shutdown.guard_weak();
    // Holds no guard: it only flips readiness.
    tokio::spawn(async move {
        signalled.shutdown_signal_triggered().await;
        readiness.start_draining();
        info!("rama: shutdown signalled, unready; accepting for {delay:?} more");
    });
    let delay_over = shutdown.guard_weak();
    // Holds a guard, so the drain also waits for the L4 sessions.
    shutdown.spawn_task(async move {
        delay_over.cancelled().await;
        l4.stop_accepting();
        l4.idle().await;
    });
    shutdown
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_default_parse_and_must_fit_the_grace_period() {
        let s = |delay: u64, drain: u64| Ok(DrainSettings { delay: Duration::from_secs(delay), drain: Duration::from_secs(drain) });
        // (delay, drain, grace, result or a fragment of the error)
        type Case<'a> = (Option<&'a str>, Option<&'a str>, Option<&'a str>, Result<DrainSettings, &'a str>);
        let cases: [Case; 9] = [
            (None, None, None, s(5, 25)),
            (Some("0"), Some(" 10 "), None, s(0, 10)),
            (Some("20"), Some("50"), Some("80"), s(20, 50)),
            (Some("5s"), None, None, Err("PORTUS_DRAIN_DELAY_SECONDS")),
            (None, Some("-1"), None, Err("PORTUS_DRAIN_SECONDS")),
            (None, Some(""), None, Err("PORTUS_DRAIN_SECONDS")),
            (None, None, Some("thirty"), Err("PORTUS_TERMINATION_GRACE_SECONDS")),
            (Some("10"), Some("25"), None, Err("must be less than")),
            (None, None, Some("30"), Err("must be less than")),
        ];
        for (delay, drain, grace, want) in cases {
            let got = DrainSettings::parse(delay, drain, grace);
            match (&got, want) {
                (Ok(g), Ok(w)) => assert_eq!(*g, w, "{delay:?} {drain:?} {grace:?}"),
                (Err(e), Err(fragment)) => assert!(e.contains(fragment), "{delay:?} {drain:?} {grace:?}: {e}"),
                _ => panic!("{delay:?} {drain:?} {grace:?}: got {got:?}, want {want:?}"),
            }
        }
    }

    fn configured() -> Arc<Readiness> {
        let r = Arc::new(Readiness::default());
        r.mark_configured();
        r
    }

    #[tokio::test(start_paused = true)]
    async fn a_refusal_drains_like_sigterm_and_is_recorded_for_the_exit_code() {
        for refused in [false, true] {
            let (sigterm, os) = tokio::sync::oneshot::channel::<()>();
            let (refuse, refusals) = tokio::sync::oneshot::channel::<String>();
            let refusal = Arc::new(std::sync::OnceLock::new());
            let readiness = configured();
            let l4 = L4Drain::default();
            let _shutdown = graceful_shutdown(stop_signal(os, refusals, refusal.clone()), Duration::from_secs(5), readiness.clone(), l4.clone());
            tokio::task::yield_now().await;
            assert!(readiness.is_ready(), "refused={refused}");
            if refused {
                refuse.send("the controller refused this data plane".into()).expect("refuse");
            } else {
                sigterm.send(()).expect("sigterm");
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(!readiness.is_ready(), "refused={refused}: unready at once");
            assert!(!l4.is_stopped(), "refused={refused}: still accepting during the delay");
            tokio::time::sleep(Duration::from_millis(5_100)).await;
            assert!(l4.is_stopped(), "refused={refused}: stops accepting after the delay");
            assert_eq!(refusal.get().is_some(), refused, "only a refusal makes the exit code 1");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn the_signal_makes_the_pod_unready_at_once_and_stops_accepting_after_the_delay() {
        let (fire, signal) = tokio::sync::oneshot::channel::<()>();
        let readiness = configured();
        let l4 = L4Drain::default();
        let shutdown = graceful_shutdown(signal, Duration::from_secs(5), readiness.clone(), l4.clone());
        let guard = shutdown.guard_weak();
        tokio::task::yield_now().await;
        assert!(readiness.is_ready() && !l4.is_stopped());

        fire.send(()).expect("signal");
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert!(!readiness.is_ready(), "unready as soon as the signal arrives");
        assert!(!l4.is_stopped(), "still accepting during the delay");

        tokio::time::sleep(Duration::from_millis(4_900)).await;
        assert!(!l4.is_stopped(), "still accepting just before the delay ends");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(l4.is_stopped(), "listening sockets close once the delay ends");
        guard.cancelled().await;
        let drained = shutdown.shutdown_with_limit(Duration::from_secs(1)).await;
        assert!(drained.is_ok(), "nothing in flight, the drain completes: {drained:?}");
    }
}
