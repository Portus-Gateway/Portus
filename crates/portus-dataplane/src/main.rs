//! Portus data plane: `portus-dataplane-core` bootstrapped onto the Rama
//! network stack.

mod rama;

use portus_dataplane_core::bootstrap::{bootstrap, fatal};

#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

fn init_logging() {
    // Lock-free logging: tracing-subscriber replaces env_logger.
    // env_logger acquires a stderr mutex on EVERY log level check, even when
    // filtered out — profiling showed 13% of CPU burned on mutex contention.
    // tracing-subscriber's EnvFilter uses lock-free atomics for level filtering:
    // filtered-out messages have zero contention across worker threads.
    // LogTracer bridges the log:: macros (core and Rama) through tracing's filter path.
    use tracing_subscriber::prelude::*;
    use tracing_subscriber::{fmt, EnvFilter};

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let format = std::env::var("LOG_FORMAT").unwrap_or_default();
    let layer = fmt::layer().with_writer(std::io::stderr).with_target(true).with_ansi(false);
    let registry = tracing_subscriber::registry().with(filter);
    if format == "json" {
        // Flattened, so `message` sits beside `timestamp`, `level` and
        // `target` as in the other binaries' JSON lines.
        registry.with(layer.json().flatten_event(true).with_current_span(false).with_span_list(false)).init();
    } else {
        registry.with(layer).init();
    }
    tracing_log::LogTracer::init().ok();
    if !matches!(format.as_str(), "" | "json" | "text") {
        log::warn!("LOG_FORMAT={format:?} is not json or text; logging text");
    }
}

fn main() {
    portus_types::panic::abort_on_uncaught_panic();
    rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .expect("failed to install rustls crypto provider");
    init_logging();

    // Checked before waiting for a config, so a bad value fails the rollout
    // at once instead of at the first SIGTERM.
    let drain = rama::drain::DrainSettings::from_env().unwrap_or_else(|e| fatal(&e));
    let boot = bootstrap().unwrap_or_else(|e| fatal(&e));
    rama::run(boot, drain);
}
