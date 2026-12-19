//! Log initialisation shared by the binaries that log through `env_logger`.

use std::io::Write;

/// Install the `log` backend: `RUST_LOG` filters (`default_filter` when it is
/// unset); `LOG_FORMAT=json` writes one JSON object per line on stderr
/// (`timestamp`, `level`, `target`, `message`: the keys the dataplane's
/// tracing output uses), anything else the plain text format. A JSON line
/// carries only what the text line does.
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

fn json_line(timestamp: &str, level: &str, target: &str, message: &str) -> String {
    serde_json::json!({ "timestamp": timestamp, "level": level, "target": target, "message": message }).to_string()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_json_line_uses_the_dataplanes_keys() {
        let line: serde_json::Value = serde_json::from_str(&super::json_line("2026-12-19T10:00:00.000Z", "INFO", "portus_controller", "hello")).unwrap();
        assert_eq!(line, serde_json::json!({"timestamp": "2026-12-19T10:00:00.000Z", "level": "INFO", "target": "portus_controller", "message": "hello"}));
    }
}
