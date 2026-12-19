//! The last config a data plane applied, kept on the pod's filesystem so a
//! container that restarts while the controller is unreachable serves it
//! instead of crash-looping on the first-config timeout.
//!
//! The provisioner mounts a memory-backed emptyDir for it: the file carries
//! TLS private keys and credentials, so it never reaches the node's disk, and
//! it lives exactly as long as the pod. The file is a SHA-256 of the encoded
//! `CompiledConfig` followed by the encoding, so a torn write or a flipped bit
//! is refused rather than decoded into a wrong config.

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use portus_types::CompiledConfig;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::config_receiver::is_schema_compatible;

/// Largest encoded config kept: the config stream's own message limit.
pub const MAX_CONFIG_BYTES: usize = 64 * 1024 * 1024;

const DIGEST_LEN: usize = 32;

/// `PORTUS_CONFIG_CACHE`, set by the provisioner; unset means no cache.
pub fn path_from_env() -> Option<PathBuf> {
    std::env::var_os("PORTUS_CONFIG_CACHE").map(PathBuf::from)
}

/// Replace the cached config with `encoded` (a `CompiledConfig` encoding):
/// written to a sibling file readable by the owner only, then renamed over.
pub fn save(path: &Path, encoded: &[u8]) -> std::io::Result<()> {
    if encoded.len() > MAX_CONFIG_BYTES {
        return Err(std::io::Error::other(format!(
            "config is {} bytes, over the {MAX_CONFIG_BYTES}-byte cache limit",
            encoded.len()
        )));
    }
    let tmp = path.with_extension("tmp");
    let mut file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    file.write_all(&Sha256::digest(encoded))?;
    file.write_all(encoded)?;
    drop(file);
    std::fs::rename(&tmp, path)
}

/// The cached config, or `None` when there is none or it cannot be trusted
/// (too large, digest mismatch, undecodable, version 0, incompatible schema).
/// Every refusal is logged with what to look at.
pub fn load(path: &Path) -> Option<CompiledConfig> {
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            log::info!("no cached config at {}", path.display());
            return None;
        }
        Err(e) => {
            log::warn!("ignoring the cached config at {}: {e}", path.display());
            return None;
        }
    };
    let limit = DIGEST_LEN + MAX_CONFIG_BYTES;
    let mut bytes = Vec::new();
    if let Err(e) = (&mut file).take(limit as u64 + 1).read_to_end(&mut bytes) {
        log::warn!("ignoring the cached config at {}: {e}", path.display());
        return None;
    }
    if bytes.len() > limit {
        log::warn!("ignoring the cached config at {}: larger than {limit} bytes", path.display());
        return None;
    }
    let Some((digest, encoded)) = bytes.split_at_checked(DIGEST_LEN) else {
        log::warn!("ignoring the cached config at {}: truncated ({} bytes)", path.display(), bytes.len());
        return None;
    };
    if Sha256::digest(encoded).as_slice() != digest {
        log::warn!("ignoring the cached config at {}: digest mismatch (torn write or corruption)", path.display());
        return None;
    }
    let config = match CompiledConfig::decode(encoded) {
        Ok(c) => c,
        Err(e) => {
            log::warn!("ignoring the cached config at {}: {e}", path.display());
            return None;
        }
    };
    if config.version == 0 || !is_schema_compatible(&config.schema_version) {
        log::warn!(
            "ignoring the cached config at {}: version {} schema {:?} cannot be served",
            path.display(),
            config.version,
            config.schema_version
        );
        return None;
    }
    Some(config)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(version: u64, schema: &str) -> CompiledConfig {
        CompiledConfig {
            version,
            fingerprint: 0xfeed,
            schema_version: schema.into(),
            routes: vec![portus_types::RouteConfig { host: "cached.example.com".into(), ..Default::default() }],
            ..Default::default()
        }
    }

    fn temp_path(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("portus-config-cache-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir.join("config.pb")
    }

    #[test]
    fn loads_only_a_whole_trusted_config() {
        type Damage = fn(&Path);
        let cases: [(&str, CompiledConfig, Damage, bool); 7] = [
            ("intact", config(7, "1.0.0"), |_| {}, true),
            ("missing", config(7, "1.0.0"), |p| std::fs::remove_file(p).expect("remove"), false),
            ("bit flipped", config(7, "1.0.0"), |p| {
                let mut b = std::fs::read(p).expect("read");
                let last = b.len() - 1;
                b[last] ^= 1;
                std::fs::write(p, b).expect("write");
            }, false),
            ("truncated", config(7, "1.0.0"), |p| {
                let b = std::fs::read(p).expect("read");
                std::fs::write(p, &b[..b.len() / 2]).expect("write");
            }, false),
            ("over the size limit", config(7, "1.0.0"), |p| {
                let f = std::fs::OpenOptions::new().write(true).open(p).expect("open");
                f.set_len((DIGEST_LEN + MAX_CONFIG_BYTES + 1) as u64).expect("grow sparse");
            }, false),
            ("version 0", config(0, "1.0.0"), |_| {}, false),
            ("unknown major schema", config(7, "2.0.0"), |_| {}, false),
        ];
        for (name, cfg, damage, loads) in cases {
            let path = temp_path(&name.replace(' ', "-"));
            save(&path, &cfg.encode_to_vec()).expect("save");
            damage(&path);
            let loaded = load(&path);
            assert_eq!(loaded.is_some(), loads, "{name}");
            if let Some(c) = loaded {
                assert_eq!((c.version, c.fingerprint, c.routes[0].host.as_str()), (7, 0xfeed, "cached.example.com"), "{name}");
            }
        }
    }

    #[test]
    fn the_cache_file_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        save(&path, &config(7, "1.0.0").encode_to_vec()).expect("save");
        let mode = std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "it holds TLS private keys");
    }
}
