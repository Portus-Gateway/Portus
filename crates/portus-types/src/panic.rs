//! Panics in Portus binaries. The release profile unwinds so the places that
//! catch a panic on purpose survive it: the controller's config compile, and in
//! the data plane one request's handler, its response body and the request
//! body sent upstream. Every other panic aborts the process, as
//! `panic = "abort"` did, so Kubernetes restarts the pod instead of leaving it
//! running without the thread or task that panicked.

use std::any::Any;
use std::cell::Cell;
use std::future::Future;
use std::panic::{self, AssertUnwindSafe};
use std::pin::pin;
use std::task::Poll;

thread_local! {
    /// How many [`catch`] scopes are open on this thread.
    static CATCHING: Cell<u32> = const { Cell::new(0) };
}

struct Scope;

impl Scope {
    fn enter() -> Self {
        CATCHING.with(|c| c.set(c.get() + 1));
        Scope
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        CATCHING.with(|c| c.set(c.get() - 1));
    }
}

/// Report a panic as the default hook does, then abort the process unless it
/// happened inside [`catch`] or [`catch_future`]. Call first thing in `main`.
pub fn abort_on_uncaught_panic() {
    let report = panic::take_hook();
    panic::set_hook(Box::new(move |info| {
        report(info);
        if CATCHING.with(Cell::get) == 0 {
            std::process::abort();
        }
    }));
}

/// Run `f`, turning a panic into `Err` instead of aborting the process.
pub fn catch<R>(f: impl FnOnce() -> R) -> std::thread::Result<R> {
    let _scope = Scope::enter();
    panic::catch_unwind(AssertUnwindSafe(f))
}

/// Await `fut`, turning a panic in any of its polls, or in dropping it, into
/// `Err`. Dropped before it finishes (the client went away), `fut` is still
/// dropped in a catch scope; the hook has reported any panic there.
pub async fn catch_future<F: Future>(fut: F) -> std::thread::Result<F::Output> {
    let mut slot = DropCaught(pin!(Some(fut)));
    std::future::poll_fn(move |cx| {
        let Some(fut) = slot.0.as_mut().as_pin_mut() else {
            return Poll::Ready(Err(Box::new("catch_future polled after it finished") as Box<dyn Any + Send>));
        };
        match catch(|| fut.poll(cx)) {
            Ok(Poll::Pending) => Poll::Pending,
            Ok(Poll::Ready(out)) => Poll::Ready(slot.drop_future().map(|()| out)),
            Err(payload) => {
                if let Err(again) = slot.drop_future() {
                    log::error!("dropping a future that panicked panicked again ({})", message(&*again));
                }
                Poll::Ready(Err(payload))
            }
        }
    })
    .await
}

/// A pinned future slot that drops its future in a catch scope.
struct DropCaught<'a, F>(std::pin::Pin<&'a mut Option<F>>);

impl<F> DropCaught<'_, F> {
    fn drop_future(&mut self) -> std::thread::Result<()> {
        catch(|| self.0.set(None))
    }
}

impl<F> Drop for DropCaught<'_, F> {
    fn drop(&mut self) {
        if let Err(e) = self.drop_future() {
            log::error!("dropping an unfinished future panicked ({})", message(&*e));
        }
    }
}

/// A panic payload's message, for a log line.
pub fn message(payload: &(dyn Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("unknown panic")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    const CHILD: &str = "PORTUS_PANIC_TEST_CHILD";
    const SIGABRT: i32 = 6;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime")
    }

    struct PanicsOnDrop;

    impl Drop for PanicsOnDrop {
        fn drop(&mut self) {
            panic!("injected drop panic");
        }
    }

    /// Finishes on the first poll; panics only when dropped afterwards.
    struct ReadyThenPanicsOnDrop(#[allow(dead_code)] PanicsOnDrop);

    impl Future for ReadyThenPanicsOnDrop {
        type Output = ();
        fn poll(self: std::pin::Pin<&mut Self>, _: &mut std::task::Context<'_>) -> Poll<()> {
            Poll::Ready(())
        }
    }

    /// The child side: install the hook, panic as `case` says, exit 0 if still alive.
    fn child(case: &str) {
        abort_on_uncaught_panic();
        match case {
            "thread" => assert!(std::thread::spawn(|| panic!("injected")).join().is_err()),
            "task" => runtime().block_on(async { assert!(tokio::spawn(async { panic!("injected") }).await.is_err()) }),
            "catch" => assert!(catch(|| panic!("injected")).is_err()),
            "catch_future" => runtime().block_on(async {
                let caught = catch_future(async {
                    tokio::task::yield_now().await;
                    panic!("injected after a pending poll")
                });
                assert!(caught.await.is_err());
            }),
            "catch_future_drop" => runtime().block_on(async {
                assert!(catch_future(ReadyThenPanicsOnDrop(PanicsOnDrop)).await.is_err(), "a panic dropping the finished future is an Err");
            }),
            "catch_future_cancelled" => runtime().block_on(async {
                let caught = catch_future(async {
                    let _bomb = PanicsOnDrop;
                    std::future::pending::<()>().await;
                });
                assert!(tokio::time::timeout(std::time::Duration::from_millis(10), caught).await.is_err(), "dropped unfinished");
            }),
            other => unreachable!("unknown case {other}"),
        }
    }

    #[test]
    fn a_panic_outside_a_catch_scope_aborts_the_process() {
        if let Ok(case) = std::env::var(CHILD) {
            return child(&case);
        }
        let me = std::env::current_exe().expect("test binary");
        for (case, aborts) in [("thread", true), ("task", true), ("catch", false), ("catch_future", false), ("catch_future_drop", false), ("catch_future_cancelled", false)] {
            let out = Command::new(&me)
                .args(["panic::tests::a_panic_outside_a_catch_scope_aborts_the_process", "--exact", "--test-threads=1"])
                .env(CHILD, case)
                .output()
                .expect("run the child");
            if aborts {
                assert_eq!(out.status.signal(), Some(SIGABRT), "{case}: {:?}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
            } else {
                assert!(out.status.success(), "{case}: {:?}\n{}", out.status, String::from_utf8_lossy(&out.stderr));
            }
        }
    }
}
