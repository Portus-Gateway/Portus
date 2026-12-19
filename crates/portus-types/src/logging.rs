//! Log initialisation shared by the binaries that log through `env_logger`.

use std::io::Write;

/// Install the `log` backend: `RUST_LOG` filters (`default_filter` when it is
/// unset); `LOG_FORMAT=json` writes one JSON object per line on stderr
/// (`ts`, `level`, `target`, `msg`), anything else the plain text format.
/// A JSON line carries only what the text line does.
pub fn init(default_filter: &str) {
    let format = std::env::var("LOG_FORMAT").unwrap_or_default();
    let mut builder = env_logger::Builder::from_env(env_logger::Env::default().default_filter_or(default_filter));
    if format == "json" {
        builder.format(|buf, record| {
            let line = json_line(&buf.timestamp_millis().to_string(), record.level().as_str(), record.target(), &record.args().to_string());
            writeln!(buf, "{line}")
        });
    }
    builder.init();
    if !matches!(format.as_str(), "" | "json" | "text") {
        log::warn!("LOG_FORMAT={format:?} is not json or text; logging text");
    }
}

fn json_line(ts: &str, level: &str, target: &str, msg: &str) -> String {
    serde_json::json!({ "ts": ts, "level": level, "target": target, "msg": msg }).to_string()
}
