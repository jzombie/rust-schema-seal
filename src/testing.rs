//! Test helper: verify a committed lock in `cargo test`, mint it with
//! `SCHEMA_SEAL_MINT=1`.
//!
//! Workflow for downstream repos that materialize a [`TableSchema`] in code:
//! ```
//! # fn demo() -> Result<(), Box<dyn std::error::Error>> {
//! use schema_seal::testing::check_lock;
//! use std::path::Path;
//!
//! let schema = my_spec();
//! # let schema = schema_seal::TableSchema { id: "demo".into(), version: "1".into(), description: None, order_significant: true, columns: vec![] };
//! # let dir = std::env::temp_dir();
//! # let _ = dir;
//! check_lock(
//!     &Path::new("schemas/demo.v1.sealed.json"),
//!     &schema,
//!     &my_signing_key(),
//!     "2026-01-01T00:00:00Z",
//! )?;
//! # Ok(())
//! # }
//! # fn my_spec() -> schema_seal::TableSchema { unimplemented!() }
//! # fn my_signing_key() -> schema_seal::SigningKey { schema_seal::SigningKey::from_bytes(&[7u8; 32]) }
//! ```
//! Normal `cargo test` loads the lockfile, verifies the signature, and
//! requires byte-identical canonical bytes. With `SCHEMA_SEAL_MINT=1` set,
//! the same call cuts `seal` (new file) or `seal_next` (existing file) and
//! writes the lockfile instead, so no custom binary is needed.
//!
//! [`TableSchema`]: crate::TableSchema

use crate::{SchemaMetadata, SealedFile, SigningKey, TableSchema, TrustStore};
use std::path::Path;

/// Verify `path` against `expected` without a trust store (raw key).
/// Mints when `SCHEMA_SEAL_MINT=1` is set (see [`check_lock`]).
pub fn check_lock(
    path: &Path,
    expected: &TableSchema,
    signing_key: &SigningKey,
    sealed_at: &str,
) -> Result<(), crate::SealError> {
    let verifying = signing_key.verifying_key();
    if std::env::var("SCHEMA_SEAL_MINT").as_deref() == Ok("1") {
        mint_lock(path, expected, signing_key, sealed_at)?;
        return Ok(());
    }
    let raw = std::fs::read_to_string(path)
        .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
    let sealed = SealedFile::from_json(&raw)
        .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
    let got = sealed.verify_into_schema(&verifying)?;
    if got.canonical_bytes() != expected.canonical_bytes() {
        return Err(crate::SealError::TrustFile(format!(
            "{}: canonical bytes drift without a matching seal",
            path.display()
        )));
    }
    Ok(())
}

/// Mint `path` from `expected`: `seal` when the file is missing, `seal_next`
/// when it exists. Used by [`check_lock`] under `SCHEMA_SEAL_MINT=1`.
pub fn mint_lock(
    path: &Path,
    expected: &TableSchema,
    signing_key: &SigningKey,
    sealed_at: &str,
) -> Result<SealedFile, crate::SealError> {
    let verifying = signing_key.verifying_key();
    let sealed = match std::fs::read_to_string(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => SealedFile::seal(
            expected.clone(),
            signing_key,
            SchemaMetadata::default(),
            sealed_at,
        )?,
        Err(e) => {
            return Err(crate::SealError::TrustFile(format!(
                "{}: {e}",
                path.display()
            )));
        }
        Ok(raw) => {
            let old = SealedFile::from_json(&raw)
                .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
            SealedFile::seal_next(
                &old,
                expected.clone(),
                signing_key,
                &verifying,
                SchemaMetadata::default(),
                sealed_at,
            )?
        }
    };
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
        }
    }
    std::fs::write(path, sealed.to_json_pretty())
        .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
    Ok(sealed)
}

/// Verify `sealed` through `store` and require equality with `expected`.
/// No minting: trust-store checks never auto-write.
pub fn check_lock_with_store(
    store: &TrustStore,
    sealed: SealedFile,
    expected: &TableSchema,
) -> Result<TableSchema, crate::SealError> {
    store.verify_matches(sealed, expected)
}

// ── Keyless lockfile enforcement (no seals, no trust store) ─────────────────
//
// These `assert_*` helpers are the whole per-repo test surface for keyless
// repos: the logic lives here, each downstream test is a three-line call.
// They panic (not `Result`) because they are test-only gates.

/// Lockfile path for one spec inside `dir`: `<dir>/<id>.v<version>.json`.
pub fn lockfile_path(dir: &Path, spec: &TableSchema) -> std::path::PathBuf {
    dir.join(format!("{}.v{}.json", spec.id, spec.version))
}

/// Canonical version grammar (`^[1-9][0-9]*$`): no `0`, no leading zeros.
fn is_canonical_version_str(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty() && b[0] >= b'1' && b[0] <= b'9' && b.iter().all(|c| c.is_ascii_digit())
}

/// Write `specs` as pretty `<id>.v<version>.json` files into `dir`
/// (plus trailing newline). Called from an env-gated dump test; normal
/// `cargo test` never writes.
pub fn dump_specs_to_dir(specs: &[TableSchema], dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for spec in specs {
        let path = lockfile_path(dir, spec);
        let mut pretty =
            serde_json::to_string_pretty(spec).map_err(|e| format!("{}: {e}", spec.id))?;
        pretty.push('\n');
        std::fs::write(&path, pretty).map_err(|e| format!("{}: {e}", path.display()))?;
    }
    Ok(())
}

/// Assert every committed `<id>.v<version>.json` in `dir` is byte-identical
/// to the code-derived spec. A mismatch fails demanding a version bump —
/// vN files are immutable, so forgetting to bump can never pass:
///
/// ```text
/// schema `provenance` v1 rewritten in place: bump `version` and dump the
/// new file instead of editing v1
/// ```
///
/// A missing file is a hard failure (dump it with `SCHEMA_SEAL_DUMP=1`,
/// then commit it).
pub fn assert_lockfiles_match(specs: &[TableSchema], dir: &Path) {
    for spec in specs {
        let path = lockfile_path(dir, spec);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("read {} (dump it, then commit it)", path.display()));
        let committed: TableSchema = serde_json::from_str(&raw)
            .unwrap_or_else(|_| panic!("parse {} (not valid TableSchema JSON)", path.display()));
        assert_eq!(
            committed.canonical_bytes(),
            spec.canonical_bytes(),
            "schema `{}` v{} rewritten in place: bump `version` and dump the new file instead of editing v{}",
            spec.id,
            spec.version,
            spec.version
        );
    }
}

/// Assert the lockfiles in `dir` form a backward-compatible chain per id:
/// ordered by version, no `Major` step between consecutive files. A
/// breaking change must ship as a new `id`, never as a bumped version.
/// (Vacuous with one version per id; activates when v2 lands.)
pub fn assert_chain_compatible(dir: &Path) {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, Vec<(u64, TableSchema)>> = BTreeMap::new();
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|_| panic!("read {} (no lockfiles?)", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        // Unsigned lockfiles only; `*.sealed.json` envelopes live beside
        // them but are verified through the trust store, not diffed here.
        if name.ends_with(".sealed.json") {
            continue;
        }
        let Some(rest) = name.strip_suffix(".json") else {
            continue;
        };
        let Some((id, version)) = rest.rsplit_once(".v") else {
            continue;
        };
        let v: u64 = version
            .parse()
            .unwrap_or_else(|_| panic!("non-numeric version in {name}"));
        let raw = std::fs::read_to_string(entry.path()).expect("read lockfile");
        let schema: TableSchema =
            serde_json::from_str(&raw).unwrap_or_else(|_| panic!("parse {name}"));
        // Filenames are untrusted input: the payload must agree with them,
        // and both must use canonical versions (no `01`, no `0`).
        assert!(
            is_canonical_version_str(version),
            "non-canonical version in filename {name}"
        );
        assert_eq!(
            schema.id, id,
            "lockfile {name} id mismatch: filename says `{id}`, payload says `{}`",
            schema.id
        );
        assert_eq!(
            schema.version, version,
            "lockfile {name} version mismatch: filename says v{version}, payload says v{}",
            schema.version
        );
        crate::validate_schema(&schema).unwrap_or_else(|e| panic!("invalid lockfile {name}: {e}"));
        by_id.entry(id.to_string()).or_default().push((v, schema));
    }
    assert!(
        !by_id.is_empty(),
        "no *.json lockfiles in {}",
        dir.display()
    );
    for (id, mut versions) in by_id {
        versions.sort_by_key(|(v, _)| *v);
        for pair in versions.windows(2) {
            let (old_v, old) = &pair[0];
            let (new_v, new) = &pair[1];
            assert!(
                new_v > old_v,
                "duplicate version v{old_v} for schema `{id}`"
            );
            if let crate::Compatibility::Major { breaking } = crate::diff(old, new) {
                panic!(
                    "schema `{id}` v{old_v} -> v{new_v} is breaking (ship a new id instead):\n{}",
                    breaking.join("\n")
                );
            }
        }
    }
}

/// Assert every spec's lockfile is committed to git under `repo_dir`:
/// no staged/unstaged changes under the lockfile dir, and `git log`
/// returns a hash per file. The hash is the commit binding — public,
/// honest, zero crypto theater.
pub fn assert_specs_committed(specs: &[TableSchema], repo_dir: &Path, subdir: &str) {
    let out = std::process::Command::new("git")
        .args(["status", "--porcelain", "--", subdir])
        .current_dir(repo_dir)
        .output()
        .expect("git status runs");
    assert!(
        out.status.success(),
        "git status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let porcelain = String::from_utf8_lossy(&out.stdout);
    assert!(
        porcelain.trim().is_empty(),
        "uncommitted lockfile changes (dumped but not committed?):\n{porcelain}"
    );
    for spec in specs {
        let rel = format!("{subdir}/{}.v{}.json", spec.id, spec.version);
        let out = std::process::Command::new("git")
            .args(["log", "-1", "--format=%H", "--", &rel])
            .current_dir(repo_dir)
            .output()
            .expect("git log runs");
        assert!(
            out.status.success(),
            "git log failed for {rel}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let hash = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(!hash.is_empty(), "lockfile {rel} has no commit");
    }
}

#[cfg(test)]
mod keyless_tests {
    use super::*;
    use crate::{ColumnSpec, LogicalType};

    fn spec(id: &str, version: &str, nullable: bool) -> TableSchema {
        TableSchema {
            id: id.into(),
            version: version.into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new("a", LogicalType::Utf8, nullable, "A.")],
        }
    }

    fn tmpdir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("schema-seal-test-{}-{}", name, std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn lockfiles_match_and_dump_roundtrip() {
        let dir = tmpdir("match");
        let specs = vec![spec("s", "1", false)];
        dump_specs_to_dir(&specs, &dir).unwrap();
        assert_lockfiles_match(&specs, &dir);
        assert_chain_compatible(&dir);
        // In-place rewrite fails.
        let mut v2 = spec("s", "1", false);
        v2.columns[0].nullable = true;
        let bad = std::panic::catch_unwind(|| assert_lockfiles_match(&[v2], &dir));
        assert!(bad.is_err(), "in-place rewrite must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_rejects_major_step() {
        let dir = tmpdir("chain");
        dump_specs_to_dir(&[spec("s", "1", false)], &dir).unwrap();
        let mut v2 = spec("s", "2", false);
        v2.columns.clear();
        dump_specs_to_dir(&[v2], &dir).unwrap();
        let bad = std::panic::catch_unwind(|| assert_chain_compatible(&dir));
        assert!(bad.is_err(), "removed column across versions must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
