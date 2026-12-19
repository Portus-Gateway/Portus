//! The last config a data plane applied, kept on the pod's filesystem so a
//! container that restarts while the controller is unreachable serves it
//! instead of crash-looping on the first-config timeout.
//!
//! The provisioner mounts a memory-backed emptyDir for it: the file carries
//! TLS private keys and credentials, so it never reaches the node's disk, and
//! it lives exactly as long as the pod. The file is a SHA-256 of the encoded
//! `CompiledConfig` followed by the encoding, so a torn write or a flipped bit
//! is refused rather than decoded into a wrong config.

use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use portus_types::CompiledConfig;
use prost::Message;
use sha2::{Digest, Sha256};

use crate::config_receiver::{schema_skew, SchemaSkew};

/// Largest encoded config kept. 1,000 routes and 100 certificates encode to
/// about 1 MiB (`a_large_config_fits_the_cache_with_headroom`); a larger
/// config is served but not cached. The file lives in memory and counts
/// against the pod's memory limit, so the cap stays near what real configs
/// need rather than the stream's 64 MiB message limit.
pub const MAX_CONFIG_BYTES: usize = portus_types::CONFIG_CACHE_MAX_BYTES;

const DIGEST_LEN: usize = 32;

/// `PORTUS_CONFIG_CACHE`, set by the provisioner; unset means no cache.
pub fn path_from_env() -> Option<PathBuf> {
    std::env::var_os("PORTUS_CONFIG_CACHE").map(PathBuf::from)
}

/// Replace the cached config with `config`: written to a sibling file
/// readable by the owner only, then renamed over. The encoding goes to the
/// file one element at a time, so caching never holds a second copy of the
/// config in memory.
pub fn save(path: &Path, config: &CompiledConfig) -> std::io::Result<()> {
    let written = write(path, config);
    if written.is_err() {
        // The older config must not stand in for the one being served.
        for stale in [path.to_path_buf(), path.with_extension("tmp")] {
            if let Err(e) = std::fs::remove_file(&stale)
                && e.kind() != std::io::ErrorKind::NotFound
            {
                log::error!("could not delete the stale cached config at {}: {e}", stale.display());
            }
        }
    }
    written
}

fn write(path: &Path, config: &CompiledConfig) -> std::io::Result<()> {
    let len = config.encoded_len();
    if len > MAX_CONFIG_BYTES {
        return Err(std::io::Error::other(format!("config is {len} bytes, over the {MAX_CONFIG_BYTES}-byte cache limit")));
    }
    let tmp = path.with_extension("tmp");
    let file = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
    let mut out = HashingWriter { file: BufWriter::new(file), hash: Sha256::new(), written: 0 };
    // The digest goes first; it is known only at the end.
    out.file.write_all(&[0; DIGEST_LEN])?;
    encode_streamed(config, &mut out)?;
    if out.written != len {
        return Err(std::io::Error::other(format!(
            "wrote {} bytes where the config encodes to {len}: encode_streamed is missing a CompiledConfig field",
            out.written
        )));
    }
    let digest = out.hash.finalize();
    let mut file = out.file.into_inner().map_err(|e| e.into_error())?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&digest)?;
    drop(file);
    std::fs::rename(&tmp, path)
}

/// The file being written and the SHA-256 of what has gone into it after the
/// digest slot.
struct HashingWriter {
    file: BufWriter<std::fs::File>,
    hash: Sha256,
    written: usize,
}

impl HashingWriter {
    /// Write and hash `scratch`, then empty it for the next element.
    fn put(&mut self, scratch: &mut Vec<u8>) -> std::io::Result<()> {
        self.file.write_all(scratch)?;
        self.hash.update(&scratch[..]);
        self.written += scratch.len();
        scratch.clear();
        Ok(())
    }
}

/// `config`'s protobuf encoding, byte for byte what prost writes (fields in
/// tag order, proto3 defaults omitted), one top-level element at a time. A
/// field added to `CompiledConfig` and not here makes `save` refuse.
fn encode_streamed(c: &CompiledConfig, out: &mut HashingWriter) -> std::io::Result<()> {
    use prost::encoding::{bytes, message, string, uint64};
    let mut scratch = Vec::new();
    macro_rules! each {
        ($tag:literal, $field:expr, $enc:path) => {
            for item in &$field {
                $enc($tag, item, &mut scratch);
                out.put(&mut scratch)?;
            }
        };
    }
    if !c.schema_version.is_empty() {
        string::encode(1, &c.schema_version, &mut scratch);
    }
    if c.version != 0 {
        uint64::encode(2, &c.version, &mut scratch);
    }
    out.put(&mut scratch)?;
    each!(3, c.routes, message::encode);
    each!(4, c.backends, message::encode);
    each!(5, c.listeners, message::encode);
    each!(7, c.tls_passthrough_routes, message::encode);
    each!(8, c.tcp_proxy_routes, message::encode);
    each!(9, c.tls_passthrough_listener_hostnames, string::encode);
    if c.fingerprint != 0 {
        uint64::encode(10, &c.fingerprint, &mut scratch);
        out.put(&mut scratch)?;
    }
    each!(11, c.gateway_backend_tls, message::encode);
    each!(12, c.udp_proxy_routes, message::encode);
    each!(13, c.mcp_federations, message::encode);
    each!(14, c.issuer_keys, message::encode);
    if !c.ledger_grant.is_empty() {
        bytes::encode(15, &c.ledger_grant, &mut scratch);
        out.put(&mut scratch)?;
    }
    Ok(())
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
    if config.version == 0 || schema_skew(&config.schema_version) == SchemaSkew::Incompatible {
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
            save(&path, &cfg).expect("save");
            damage(&path);
            let loaded = load(&path);
            assert_eq!(loaded.is_some(), loads, "{name}");
            if let Some(c) = loaded {
                assert_eq!((c.version, c.fingerprint, c.routes[0].host.as_str()), (7, 0xfeed, "cached.example.com"), "{name}");
            }
        }
    }

    #[test]
    fn the_file_holds_prost_s_encoding_of_every_field() {
        // Every field named, so a field added to CompiledConfig fails to
        // compile here until encode_streamed writes it.
        let c = CompiledConfig {
            schema_version: "1.0.0".into(),
            version: 7,
            fingerprint: 0xfeed,
            routes: vec![portus_types::RouteConfig { host: "a.example.com".into(), ..Default::default() }, Default::default()],
            backends: vec![Default::default()],
            listeners: vec![Default::default()],
            tls_passthrough_routes: vec![Default::default()],
            tcp_proxy_routes: vec![Default::default()],
            udp_proxy_routes: vec![Default::default()],
            tls_passthrough_listener_hostnames: vec!["tls.example.com".into(), String::new()],
            gateway_backend_tls: vec![Default::default()],
            mcp_federations: vec![Default::default()],
            issuer_keys: vec![Default::default()],
            ledger_grant: b"grant".to_vec(),
        };
        let path = temp_path("every-field");
        save(&path, &c).expect("save");
        let file = std::fs::read(&path).expect("read");
        assert_eq!(&file[DIGEST_LEN..], &c.encode_to_vec()[..]);
        assert_eq!(&file[..DIGEST_LEN], Sha256::digest(c.encode_to_vec()).as_slice());
    }

    /// 1,000 routes and 100 HTTPS listeners, each with an RSA-4096 key and a
    /// leaf + intermediate chain (PEM sizes of a typical public certificate).
    fn large_config() -> CompiledConfig {
        let cert_pem = format!("-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n", "A".repeat(2_300)).repeat(2);
        let key_pem = format!("-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n", "B".repeat(3_200));
        let routes = (0..1_000)
            .map(|i| portus_types::RouteConfig {
                host: format!("app-{}.tenant-{}.example.com", i, i % 100),
                paths: vec![
                    portus_types::PathRule { path: format!("/api/v1/service-{i}"), match_type: "Prefix".into() },
                    portus_types::PathRule { path: "/healthz".into(), match_type: "Exact".into() },
                ],
                service_name: format!("tenant-{}/service-{i}", i % 100),
                port: 8080,
                listener_name: format!("https-{}", i % 100),
                listener_port: 443,
                header_matches: vec![portus_types::HeaderMatch { name: "x-tenant".into(), value: format!("tenant-{}", i % 100), match_type: "Exact".into() }],
                request_headers: Some(portus_types::HeaderMutation {
                    set: [("x-route".to_string(), format!("route-{i}"))].into(),
                    ..Default::default()
                }),
                ..Default::default()
            })
            .collect();
        let listeners = (0..100)
            .map(|i| portus_types::Listener {
                name: format!("https-{i}"),
                port: 443,
                protocol: "HTTPS".into(),
                hostname: format!("*.tenant-{i}.example.com"),
                tls_cert_ref: Some(portus_types::TlsCertRef { cert_pem: cert_pem.clone(), key_pem: key_pem.clone() }),
                gateway_namespace: "edge".into(),
                gateway_name: "public".into(),
                ..Default::default()
            })
            .collect();
        let backends = (0..1_000)
            .map(|i| portus_types::BackendGroup {
                service_name: format!("tenant-{}/service-{i}", i % 100),
                port: 8080,
                endpoints: (0..3).map(|e| portus_types::BackendEndpoint { address: format!("10.42.{}.{}", i % 250, e + 10), port: 8080 }).collect(),
                ..Default::default()
            })
            .collect();
        CompiledConfig { schema_version: "1.0.0".into(), version: 1, fingerprint: 1, routes, listeners, backends, ..Default::default() }
    }

    #[test]
    fn a_large_config_fits_the_cache_with_headroom() {
        let len = large_config().encoded_len();
        eprintln!("1,000 routes + 100 certificates encode to {len} bytes");
        assert!(len * 4 <= MAX_CONFIG_BYTES, "{len} bytes leaves less than 4x headroom under {MAX_CONFIG_BYTES}");
        let path = temp_path("large");
        save(&path, &large_config()).expect("save");
        assert_eq!(load(&path).expect("load").routes.len(), 1_000);
    }

    #[test]
    fn a_failed_save_leaves_no_cache_behind() {
        let path = temp_path("failed-save");
        save(&path, &config(7, "1.0.0")).expect("save");
        let mut too_big = config(8, "1.0.0");
        too_big.routes[0].host = "x".repeat(MAX_CONFIG_BYTES + 1);
        assert!(save(&path, &too_big).is_err(), "over the cap");
        assert!(!path.exists(), "the older config is gone, so a restart cannot serve it in place of the newer one");
        assert!(!path.with_extension("tmp").exists());
    }

    #[test]
    fn the_cache_file_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let path = temp_path("mode");
        save(&path, &config(7, "1.0.0")).expect("save");
        let mode = std::fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "it holds TLS private keys");
    }
}
