//! `schema-seal` CLI: seal, evolve, and verify TableSchema locks.
//!
//! Operates on schema files or stdin so downstream repos need no custom
//! binary. Examples:
//! ```text
//! schema-seal keygen --secret-out sk.hex --pub-out vk.hex
//! schema-seal seal --schema schema.json --key sk.hex --sealed-at 2026-01-01T00:00:00Z --out v1.sealed.json
//! schema-seal verify --sealed v1.sealed.json --trust-dir trusted_keys
//! schema-seal diff --old v1.json --new v2.json
//! ```

use clap::{Parser, Subcommand};
use schema_seal::{SchemaMetadata, SealedFile, TableSchema, TrustStore};
use std::path::Path;

#[derive(Parser)]
#[command(
    version,
    about,
    help_template = "{before-help}{name} {version}\n{about}\n\n{usage-heading} {usage}\n\n{all-args}{after-help}"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a fresh Ed25519 keypair as hex files.
    Keygen {
        /// Where to write the 32-byte secret key hex (never overwritten).
        #[arg(long)]
        secret_out: std::path::PathBuf,
        /// Where to write the public key hex.
        #[arg(long)]
        pub_out: std::path::PathBuf,
    },
    /// Seal a schema file into a signed lockfile.
    Seal {
        /// Schema JSON path, or `-` for stdin.
        #[arg(long)]
        schema: String,
        /// Signing key: inline hex or path to a hex file.
        #[arg(long)]
        key: String,
        /// Seal timestamp `YYYY-MM-DDTHH:MM:SSZ`.
        #[arg(long)]
        sealed_at: String,
        /// Optional human note stored outside the signed envelope.
        #[arg(long, default_value = "")]
        note: String,
        /// Output path, or `-`/omit for stdout.
        #[arg(long)]
        out: Option<String>,
    },
    /// Seal the next schema version, authenticating the previous seal.
    SealNext {
        /// Previous sealed lockfile path, or `-` for stdin.
        #[arg(long)]
        old: String,
        /// Next schema JSON path, or `-` for stdin.
        #[arg(long)]
        schema: String,
        /// New signing key: inline hex or path to a hex file.
        #[arg(long)]
        key: String,
        /// Seal timestamp `YYYY-MM-DDTHH:MM:SSZ`.
        #[arg(long)]
        sealed_at: String,
        /// Previous public key for rotation; defaults to the new key.
        #[arg(long)]
        old_pubkey: Option<String>,
        /// Optional human note stored outside the signed envelope.
        #[arg(long, default_value = "")]
        note: String,
        /// Output path, or `-`/omit for stdout.
        #[arg(long)]
        out: Option<String>,
    },
    /// Verify one seal against a public key or trust directory.
    Verify {
        /// Sealed lockfile path, or `-` for stdin.
        #[arg(long)]
        sealed: String,
        /// Verifying key: inline hex or path to a hex file.
        #[arg(long, conflicts_with = "trust_dir")]
        pubkey: Option<String>,
        /// Directory of trusted public keys.
        #[arg(long, conflicts_with = "pubkey")]
        trust_dir: Option<String>,
        /// Expected schema path, or `-` for stdin (exclusive with pins).
        #[arg(long, conflicts_with_all = ["pin_version", "pin_fingerprint"])]
        schema: Option<String>,
        /// Expected version (requires `--pin-fingerprint`).
        #[arg(long, requires = "pin_fingerprint")]
        pin_version: Option<String>,
        /// Expected fingerprint hex (requires `--pin-version`).
        #[arg(long, requires = "pin_version")]
        pin_fingerprint: Option<String>,
    },
    /// Verify a chain of seals in order.
    VerifyChain {
        /// Comma-separated sealed lockfile paths.
        #[arg(long)]
        chain: String,
        /// Verifying key: inline hex or path to a hex file.
        #[arg(long, conflicts_with = "trust_dir")]
        pubkey: Option<String>,
        /// Directory of trusted public keys.
        #[arg(long, conflicts_with = "pubkey")]
        trust_dir: Option<String>,
    },
    /// Print the compatibility verdict; exits 2 on `Major`.
    Diff {
        /// Old schema path, or `-` for stdin.
        #[arg(long)]
        old: String,
        /// New schema path, or `-` for stdin.
        #[arg(long)]
        new: String,
    },
    /// Print the SHA-256 fingerprint of a schema file.
    Fingerprint {
        /// Schema JSON path, or `-` for stdin.
        #[arg(long)]
        schema: String,
    },
}

fn read_input(path: &str) -> Result<String, String> {
    if path == "-" {
        use std::io::Read as _;
        let mut s = String::new();
        std::io::stdin()
            .read_to_string(&mut s)
            .map_err(|e| format!("stdin: {e}"))?;
        Ok(s)
    } else {
        std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))
    }
}

fn write_output(path: Option<&str>, data: &str) -> Result<(), String> {
    match path {
        None | Some("-") => {
            use std::io::Write as _;
            std::io::stdout()
                .write_all(data.as_bytes())
                .map_err(|e| format!("stdout: {e}"))
        }
        Some(p) => std::fs::write(p, data).map_err(|e| format!("{p}: {e}")),
    }
}

fn parse_schema(s: &str) -> Result<TableSchema, String> {
    serde_json::from_str(s).map_err(|e| format!("schema json: {e}"))
}

fn parse_sealed(s: &str) -> Result<SealedFile, String> {
    SealedFile::from_json(s).map_err(|e| format!("sealed json: {e}"))
}

/// Key/binary-local IO: `--key` / `--pubkey` values are either inline hex
/// or a path to a hex file. A value is treated as a path only when it
/// names an existing regular file, so extensionless hex files and
/// Windows paths work alike.
fn load_verifying_key(s: &str) -> Result<schema_seal::VerifyingKey, String> {
    let trimmed = s.trim();
    let hex_str = if Path::new(trimmed).is_file() {
        std::fs::read_to_string(trimmed).map_err(|e| format!("{trimmed}: {e}"))?
    } else {
        trimmed.to_string()
    };
    schema_seal::verifying_key_from_hex(hex_str.trim()).map_err(|e| e.to_string())
}

fn load_signing_key(s: &str) -> Result<schema_seal::SigningKey, String> {
    let trimmed = s.trim();
    let hex_str = if Path::new(trimmed).is_file() {
        std::fs::read_to_string(trimmed).map_err(|e| format!("{trimmed}: {e}"))?
    } else {
        trimmed.to_string()
    };
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("signing key hex: {e}"))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "signing key must be 32 bytes".to_string())?;
    Ok(schema_seal::SigningKey::from_bytes(&arr))
}

fn main() {
    if let Err(e) = run() {
        eprintln!("schema-seal: {e}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Keygen {
            secret_out,
            pub_out,
        } => {
            let sk = schema_seal::SigningKey::generate(&mut rand::rng());
            let vk = sk.verifying_key();
            // Fail closed: never silently overwrite key material, and never
            // leave a fresh secret world-readable.
            #[cfg(unix)]
            use std::os::unix::fs::OpenOptionsExt as _;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            opts.mode(0o600);
            opts.open(&secret_out)
                .and_then(|mut f| {
                    use std::io::Write as _;
                    f.write_all(hex::encode(sk.to_bytes()).as_bytes())
                })
                .map_err(|e| format!("{}: {e}", secret_out.display()))?;
            std::fs::write(&pub_out, hex::encode(vk.as_bytes()))
                .map_err(|e| format!("{}: {e}", pub_out.display()))?;
            eprintln!("key_id: {}", schema_seal::key_id_for(&vk));
            Ok(())
        }
        Commands::Seal {
            schema: schema_src,
            key: key_src,
            sealed_at,
            note,
            out,
        } => {
            let schema = parse_schema(&read_input(&schema_src)?)?;
            let sk = load_signing_key(&key_src)?;
            let meta = if note.is_empty() {
                SchemaMetadata::default()
            } else {
                SchemaMetadata {
                    note: Some(note),
                    ..Default::default()
                }
            };
            let sealed =
                SealedFile::seal(schema, &sk, meta, &sealed_at).map_err(|e| e.to_string())?;
            write_output(out.as_deref(), &sealed.to_json_pretty())
        }
        Commands::SealNext {
            old: old_src,
            schema: schema_src,
            key: key_src,
            sealed_at,
            old_pubkey,
            note,
            out,
        } => {
            let old = parse_sealed(&read_input(&old_src)?)?;
            let schema = parse_schema(&read_input(&schema_src)?)?;
            let sk = load_signing_key(&key_src)?;
            // Key rotation: the new key signs, the old key authenticates.
            // Defaults to self-rotation when `--old-pubkey` is omitted.
            let vk = match old_pubkey {
                Some(pk) => load_verifying_key(&pk)?,
                None => sk.verifying_key(),
            };
            let meta = if note.is_empty() {
                SchemaMetadata::default()
            } else {
                SchemaMetadata {
                    note: Some(note),
                    ..Default::default()
                }
            };
            let next = SealedFile::seal_next(&old, schema, &sk, &vk, meta, &sealed_at)
                .map_err(|e| e.to_string())?;
            write_output(out.as_deref(), &next.to_json_pretty())
        }
        Commands::Verify {
            sealed: sealed_src,
            pubkey,
            trust_dir,
            schema: schema_src,
            pin_version,
            pin_fingerprint,
        } => {
            let sealed = parse_sealed(&read_input(&sealed_src)?)?;
            // Signature check: trust store or raw public key.
            let verified: &TableSchema = if let Some(dir) = trust_dir {
                let store = TrustStore::load(Path::new(&dir)).map_err(|e| e.to_string())?;
                store.verify_schema(&sealed).map_err(|e| e.to_string())?
            } else if let Some(pk) = pubkey {
                let vk = load_verifying_key(&pk)?;
                sealed.verify_schema(&vk).map_err(|e| e.to_string())?
            } else {
                return Err("verify: --pubkey HEX|PATH or --trust-dir DIR required".into());
            };
            // Optional pinning: expected schema, or version plus fingerprint.
            // Clap already rejects `--schema` combined with pins and a lone
            // pin without its partner; re-check here so the fail-closed
            // messages stay enforced even if the clap attributes change.
            resolve_pin(schema_src, pin_version, pin_fingerprint, verified)?;
            eprintln!(
                "ok: {} v{} fp {}",
                verified.id,
                verified.version,
                verified.fingerprint_hex()
            );
            Ok(())
        }
        Commands::VerifyChain {
            chain: chain_src,
            pubkey,
            trust_dir,
        } => {
            let mut chain = Vec::new();
            for p in chain_src.split(',') {
                chain.push(parse_sealed(&read_input(p)?)?);
            }
            if let Some(dir) = trust_dir {
                let store = TrustStore::load(Path::new(&dir)).map_err(|e| e.to_string())?;
                store.verify_chain(&chain).map_err(|e| e.to_string())?;
            } else if let Some(pk) = pubkey {
                let vk = load_verifying_key(&pk)?;
                schema_seal::verify_chain(&chain, &vk).map_err(|e| e.to_string())?;
            } else {
                return Err("verify-chain: --pubkey HEX|PATH or --trust-dir DIR required".into());
            }
            eprintln!("ok: chain of {} verified", chain.len());
            Ok(())
        }
        Commands::Diff {
            old: old_src,
            new: new_src,
        } => {
            let old = parse_schema(&read_input(&old_src)?)?;
            let new = parse_schema(&read_input(&new_src)?)?;
            let verdict = schema_seal::diff(&old, &new);
            println!("{verdict:?}");
            if verdict.is_breaking() {
                std::process::exit(2);
            }
            Ok(())
        }
        Commands::Fingerprint { schema: schema_src } => {
            let schema = parse_schema(&read_input(&schema_src)?)?;
            println!("{}", schema.fingerprint_hex());
            Ok(())
        }
    }
}

/// Pin a verified schema: either an expected schema file, a
/// version-plus-fingerprint pair, or nothing. Both pin flags must travel
/// together and `--schema` is exclusive with them.
fn resolve_pin(
    schema_src: Option<String>,
    pin_version: Option<String>,
    pin_fingerprint: Option<String>,
    verified: &TableSchema,
) -> Result<(), String> {
    match (schema_src, pin_version, pin_fingerprint) {
        (Some(_), Some(_), _) | (Some(_), _, Some(_)) => {
            Err("verify: --schema cannot be combined with --pin-version/--pin-fingerprint".into())
        }
        (None, Some(_), None) | (None, None, Some(_)) => {
            Err("verify: --pin-version and --pin-fingerprint must be specified together".into())
        }
        (Some(schema_src), None, None) => {
            let expected = parse_schema(&read_input(&schema_src)?)?;
            if verified.canonical_bytes() != expected.canonical_bytes() {
                return Err("verify: canonical bytes differ from --schema".into());
            }
            Ok(())
        }
        (None, Some(v), Some(fp)) => {
            if verified.version.as_str() != v.as_str() || verified.fingerprint_hex() != fp {
                return Err(format!(
                    "verify: pinned mismatch: expected {v}:{fp}, got {}:{}",
                    verified.version,
                    verified.fingerprint_hex()
                ));
            }
            Ok(())
        }
        (None, None, None) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn verified_schema() -> TableSchema {
        serde_json::from_value(serde_json::json!({
            "id": "pin_demo",
            "version": "3",
            "order_significant": true,
            "columns": [
                {"name": "id", "logical_type": "utf8", "nullable": false}
            ]
        }))
        .expect("fixture schema parses")
    }

    fn write_schema_file(dir: &std::path::Path, name: &str, v: &serde_json::Value) -> String {
        let p = dir.join(name);
        std::fs::write(&p, serde_json::to_string_pretty(v).unwrap()).unwrap();
        p.to_str().unwrap().to_string()
    }

    fn tmpdir(tag: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("schema-seal-bin-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn pin_rejects_conflicting_or_partial_flags() {
        let verified = verified_schema();
        let err = resolve_pin(Some("s.json".into()), Some("3".into()), None, &verified)
            .expect_err("schema plus pin must fail");
        assert!(err.contains("cannot be combined"), "{err}");
        let err = resolve_pin(None, Some("3".into()), None, &verified)
            .expect_err("lone version pin must fail");
        assert!(err.contains("must be specified together"), "{err}");
        let err = resolve_pin(None, None, Some("ab".into()), &verified)
            .expect_err("lone fingerprint pin must fail");
        assert!(err.contains("must be specified together"), "{err}");
    }

    #[test]
    fn pin_accepts_matching_schema_and_pins() {
        let verified = verified_schema();
        let dir = tmpdir("pinok");
        let raw: serde_json::Value = serde_json::json!({
            "id": "pin_demo",
            "version": "3",
            "order_significant": true,
            "columns": [
                {"name": "id", "logical_type": "utf8", "nullable": false}
            ]
        });
        let path = write_schema_file(&dir, "v3.json", &raw);
        resolve_pin(Some(path), None, None, &verified).unwrap();
        resolve_pin(
            None,
            Some("3".into()),
            Some(verified.fingerprint_hex()),
            &verified,
        )
        .unwrap();
        resolve_pin(None, None, None, &verified).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn pin_rejects_mismatched_schema_and_pins() {
        let verified = verified_schema();
        let dir = tmpdir("pinbad");
        let other: serde_json::Value = serde_json::json!({
            "id": "pin_demo",
            "version": "3",
            "order_significant": true,
            "columns": [
                {"name": "id", "logical_type": "utf8", "nullable": false},
                {"name": "extra", "logical_type": "utf8", "nullable": true}
            ]
        });
        let path = write_schema_file(&dir, "other.json", &other);
        let err =
            resolve_pin(Some(path), None, None, &verified).expect_err("different bytes must fail");
        assert!(err.contains("differ from --schema"), "{err}");
        let err = resolve_pin(
            None,
            Some("4".into()),
            Some(verified.fingerprint_hex()),
            &verified,
        )
        .expect_err("wrong version must fail");
        assert!(err.contains("pinned mismatch"), "{err}");
        let err = resolve_pin(None, Some("3".into()), Some("0".repeat(64)), &verified)
            .expect_err("wrong fingerprint must fail");
        assert!(err.contains("pinned mismatch"), "{err}");
        let err = resolve_pin(Some("missing.json".into()), None, None, &verified)
            .expect_err("missing schema file must fail");
        assert!(err.contains("missing.json"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
