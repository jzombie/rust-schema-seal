//! Test helper: read-only gates that verify committed locks in
//! `cargo test`. This module never writes; all file writers are
//! crate-root functions ([`crate::mint_lock`],
//! [`crate::dump_specs_to_dir`]) that downstream generator
//! entrypoints call explicitly — never via environment variables.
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
//! // Read-only verification: only the public key is needed, never
//! // the private signing key.
//! check_lock(
//!     &Path::new("schemas/demo.v1.sealed.json"),
//!     &schema,
//!     &my_verifying_key(),
//! )?;
//! # Ok(())
//! # }
//! # fn my_spec() -> schema_seal::TableSchema { unimplemented!() }
//! # fn my_verifying_key() -> schema_seal::VerifyingKey { schema_seal::SigningKey::from_bytes(&[7u8; 32]).verifying_key() }
//! ```
//! Normal `cargo test` loads the lockfile, verifies the signature, and
//! requires byte-identical canonical bytes. To (re)cut a signed
//! lockfile, call crate-root [`crate::mint_lock`] from a generator
//! entrypoint — an `xtask`, example, or binary in the downstream
//! crate — then commit the written file.
//!
//! # Keyless spec dumps: downstream writers vs. the CLI binary
//!
//! A `TableSchema` is a Rust value in the *downstream* crate's code.
//! The `schema-seal` CLI binary cannot compile or evaluate downstream
//! code; it operates only on serialized files already on disk
//! (sealing, verifying, diffing, fingerprinting). Materializing a
//! downstream spec as `schemas/<id>.v<version>.schema.json` therefore runs
//! downstream code — an `xtask`, example, or generator binary —
//! calling the crate-root writer [`crate::dump_specs_to_dir`] (ordinary
//! serialization + file writing, deliberately not in this
//! test-assertions module):
//!
//! ```ignore
//! // In the downstream crate's xtask / example / generator binary:
//! fn main() -> Result<(), Box<dyn std::error::Error>> {
//!     let dir = Path::new("schemas");
//!     schema_seal::dump_specs_to_dir(&[my_spec()], dir, false)?;
//!     Ok(())
//! }
//! ```
//!
//! Tests in this module are read-only gates over the dumped files;
//! pair the generator above with [`crate::testing::assert_lockfiles_match`] as the
//! per-run drift gate:
//!
//! ```ignore
//! #[test]
//! fn schema_matches_committed() {
//!     let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("schemas");
//!     schema_seal::testing::assert_lockfiles_match(&[my_spec()], &dir, false);
//! }
//! ```
//!
//! Regenerate after a spec change by re-running the generator
//! entrypoint, then commit the dumped file(s). The write paths are
//! distinct: crate-root `dump_specs_to_dir` writes unsigned keyless
//! spec JSON from in-memory downstream values; crate-root
//! [`crate::mint_lock`] cuts signed `.sealed.json` lockfiles; the
//! `schema-seal` CLI seals/verifies serialized files on disk.
//!
//! [`TableSchema`]: crate::TableSchema

use crate::resolver::{
    is_stale_rolling_lockfile, parse_lockfile_name, spec_set_error, LockfileName,
};
use crate::{spec_lockfile_path, SealedFile, TableSchema, TrustStore, VerifyingKey};
use std::path::Path;

/// Verify `path` against `expected` without a trust store (raw public
/// key): the sealed file's signature must verify under
/// `verifying_key` and its schema's canonical bytes must equal
/// `expected`'s. Read-only — minting is crate-root [`crate::mint_lock`]
/// called from a generator entrypoint, so verification tests never
/// need a private `SigningKey`.
pub fn check_lock(
    path: &Path,
    expected: &TableSchema,
    verifying_key: &VerifyingKey,
) -> Result<(), crate::SealError> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
    let sealed = SealedFile::from_json(&raw)
        .map_err(|e| crate::SealError::TrustFile(format!("{}: {e}", path.display())))?;
    let got = sealed.verify_into_schema(verifying_key)?;
    if got.canonical_bytes() != expected.canonical_bytes() {
        return Err(crate::SealError::TrustFile(format!(
            "{}: canonical bytes drift without a matching seal",
            path.display()
        )));
    }
    Ok(())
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

/// Assert every committed bare lockfile in `dir` (resolved via
/// [`crate::spec_lockfile_path`] for the given `rolling` mode) is
/// byte-identical to the code-derived spec. In accumulate mode
/// (`rolling: false`) a mismatch fails demanding a version bump —
/// vN files are immutable, so forgetting to bump can never pass:
///
/// ```text
/// schema `provenance` v1 rewritten in place: bump `version` and dump the
/// new file instead of editing v1
/// ```
///
/// A missing file is a hard failure (dump it via crate-root
/// [`crate::dump_specs_to_dir`] from a generator entrypoint, then
/// commit it).
///
/// `rolling` mirrors the dump side: with `true`, this gate reads
/// the stable `<id>.schema.json` ([`crate::rolling_lockfile_path`]) instead
/// of `<id>.v<version>.schema.json`, and any versioned bare lockfile for
/// one of `specs`' ids still sitting in `dir` is a hard failure —
/// rolling dumps write the stable name and prune versioned files,
/// so a survivor means the generator was not re-run (or the stale
/// file was added back by hand). With `false`, other versions
/// beside the current file are fine (the accumulate/chain mode
/// [`assert_chain_compatible`] gates).
pub fn assert_lockfiles_match(specs: &[TableSchema], dir: &Path, rolling: bool) {
    // Same spec-set rules as the dump side, checked up front: a
    // rolling gate handed two versions of one id (or a duplicate)
    // must fail with that reason, not a misleading byte-drift panic
    // telling the caller to re-run a generator that would reject
    // the same input.
    if let Some(msg) = spec_set_error(specs, rolling) {
        panic!("{msg}");
    }
    for spec in specs {
        let path = spec_lockfile_path(dir, spec, rolling);
        let raw = std::fs::read_to_string(&path).unwrap_or_else(|_| {
            panic!(
                "read {} (dump via schema_seal::dump_specs_to_dir, then commit it)",
                path.display()
            )
        });
        let committed: TableSchema = serde_json::from_str(&raw)
            .unwrap_or_else(|_| panic!("parse {} (not valid TableSchema JSON)", path.display()));
        let drift = if rolling {
            format!(
                "schema `{}` rolling lockfile {} differs from the code spec \
                 (re-run the generator with rolling: true, then commit)",
                spec.id,
                path.display()
            )
        } else {
            format!(
                "schema `{}` v{} rewritten in place: bump `version` and dump the new file instead of editing v{}",
                spec.id,
                spec.version,
                spec.version
            )
        };
        assert_eq!(
            committed.canonical_bytes(),
            spec.canonical_bytes(),
            "{drift}"
        );
    }
    if rolling {
        // Rolling mode holds exactly one bare lockfile per id: the
        // stable `<id>.schema.json`. Any versioned `<id>.v<version>.schema.json`
        // for a gated id is stale — the rolling dump writes the
        // stable name and prunes versioned files. Sealed envelopes
        // and other ids' files are not this gate's business.
        let ids: std::collections::HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
        let entries = std::fs::read_dir(dir)
            .unwrap_or_else(|_| panic!("read {} (no lockfiles?)", dir.display()));
        for entry in entries {
            let entry = entry.expect("dir entry");
            if !entry.file_type().expect("dir entry file type").is_file() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_stale_rolling_lockfile(&name, &ids) {
                panic!(
                    "stale rolling lockfile {name}: rolling dumps write \
                     `<id>.schema.json` (re-run the generator with rolling: true)"
                );
            }
        }
    }
}

/// Assert the lockfiles in `dir` form a backward-compatible chain per id:
/// ordered by version, no `Major` step between consecutive files. A
/// breaking change must ship as a new `id`, never as a bumped version.
/// (Vacuous with one version per id; activates when v2 lands.)
///
/// Accumulate mode only: a rolling `<id>.schema.json` file in `dir`
/// is an error, not skipped — rolling keeps no history to diff, so
/// this gate cannot check it. Drop this gate in rolling mode.
pub fn assert_chain_compatible(dir: &Path) {
    use std::collections::BTreeMap;
    let mut by_id: BTreeMap<String, Vec<(u64, TableSchema)>> = BTreeMap::new();
    let entries =
        std::fs::read_dir(dir).unwrap_or_else(|_| panic!("read {} (no lockfiles?)", dir.display()));
    for entry in entries {
        let entry = entry.expect("dir entry");
        if !entry.file_type().expect("dir entry file type").is_file() {
            continue;
        }
        let name = entry.file_name().to_string_lossy().into_owned();
        // Unsigned versioned lockfiles only, via the one shared
        // filename parser: sealed envelopes and other names are not
        // chain files. A version-like `.v` suffix that is not a
        // canonical version hard-fails. A rolling file also
        // hard-fails: this gate is accumulate-only, and silently
        // skipping a rolling id would pass unchecked.
        let (id, version) = match parse_lockfile_name(&name) {
            LockfileName::Versioned { id, version } => (id, version),
            LockfileName::BadVersion => {
                panic!("non-numeric or non-canonical version in {name}")
            }
            LockfileName::Rolling { .. } => {
                panic!(
                    "rolling lockfile {name}: assert_chain_compatible needs versioned \
                     `<id>.v<N>.schema.json` files (accumulate mode). Drop this gate in \
                     rolling mode, or re-dump with rolling: false"
                )
            }
            _ => continue,
        };
        let v: u64 = version.parse().expect("canonical version parses");
        let raw = std::fs::read_to_string(entry.path()).expect("read lockfile");
        let schema: TableSchema =
            serde_json::from_str(&raw).unwrap_or_else(|_| panic!("parse {name}"));
        // Filenames are untrusted input: the payload must agree with them
        // (canonical versions guaranteed by the parser: no `01`, no `0`).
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
        "no *.schema.json lockfiles in {}",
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

/// Assert a serializable sample conforms closed-world to `spec`: serialize
/// to [`serde_json::Value`] and require strict validation via
/// [`validate_struct`](crate::validate::Validator::validate_struct).
/// One call per struct-drift test; the strict recursion lives upstream,
/// downstream repos never copy-paste [`LogicalType`](crate::LogicalType) traversal.
pub fn assert_struct_conforms<T: serde::Serialize>(spec: &TableSchema, sample: &T) {
    let validator = crate::validate::Validator::strict(spec)
        .unwrap_or_else(|e| panic!("invalid schema `{}`: {e}", spec.id));
    validator
        .validate_struct(sample)
        .unwrap_or_else(|e| panic!("{} sample violates locked schema: {e}", spec.id));
}

/// Assert every spec's lockfile is committed to git under `repo_dir`:
/// no staged/unstaged changes under the lockfile dir, and `git log`
/// returns a hash per file. The hash is the commit binding — public,
/// honest, zero crypto theater.
///
/// Absent git (missing binary, or no worktree as in tarball / `cargo
/// package` / `.git`-less container builds): skip cleanly instead of
/// failing: there is no commit to bind to.
///
/// `rolling` selects the lockfile path via the shared resolver
/// ([`crate::spec_lockfile_path`]) — pass the same mode the dump
/// used, or this gate looks for `<id>.v<version>.schema.json` files a
/// rolling dump never wrote (and pruned).
pub fn assert_specs_committed(specs: &[TableSchema], repo_dir: &Path, subdir: &str, rolling: bool) {
    if let Some(msg) = spec_set_error(specs, rolling) {
        panic!("{msg}");
    }
    assert!(
        repo_dir.is_dir(),
        "repo_dir {} does not exist",
        repo_dir.display()
    );
    // `cargo package` unpacks the `.crate` under an ancestor `.git`
    // (e.g. `<workspace>/target/package/<crate>-<version>/`), so a bare
    // `rev-parse` would climb to the outer repo and then query a gitignored
    // path. Packaged trees carry `.cargo_vcs_info.json`: skip before git.
    if !repo_dir.join(".git").exists() {
        if repo_dir.join(".cargo_vcs_info.json").is_file() {
            eprintln!(
                "schema-seal: packaged tree under {} (commit binding skipped)",
                repo_dir.display()
            );
            return;
        }
        // Other gitignored trees under an ancestor `.git` (e.g.
        // `target/package/...` or temp dirs under `target/`): skip when git
        // itself reports the directory as ignored.
        if let Ok(ignore_out) = std::process::Command::new("git")
            .args(["check-ignore", "-q", "."])
            .current_dir(repo_dir)
            .output()
        {
            if ignore_out.status.success() {
                eprintln!(
                    "schema-seal: gitignored tree under {} (commit binding skipped)",
                    repo_dir.display()
                );
                return;
            }
        }
    }
    let worktree = std::process::Command::new("git")
        .args(["rev-parse", "--is-inside-work-tree"])
        .current_dir(repo_dir)
        .output();
    match worktree {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            eprintln!("schema-seal: git binary not found (commit binding skipped)");
            return;
        }
        Err(e) => panic!("schema-seal: git rev-parse failed to run: {e}"),
        Ok(out) if out.status.success() => {
            if String::from_utf8_lossy(&out.stdout).trim() != "true" {
                eprintln!(
                    "schema-seal: no git worktree under {} (commit binding skipped)",
                    repo_dir.display()
                );
                return;
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            if stderr.to_ascii_lowercase().contains("not a git repository") {
                eprintln!(
                    "schema-seal: no git worktree under {} (commit binding skipped)",
                    repo_dir.display()
                );
                return;
            }
            panic!(
                "schema-seal: git rev-parse failed under {}: {}",
                repo_dir.display(),
                stderr.trim()
            );
        }
    }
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
        let rel = spec_lockfile_path(Path::new(subdir), spec, rolling)
            .to_string_lossy()
            .replace('\\', "/");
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
    use crate::{
        dump_specs_to_dir, mint_lock, ColumnSpec, LogicalType, SchemaMetadata, SigningKey,
    };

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
    fn lockfile_paths_resolve_by_mode() {
        let dir = Path::new("schemas");
        let s = spec("orders", "2", false);
        assert_eq!(
            crate::lockfile_path(dir, &s),
            dir.join("orders.v2.schema.json")
        );
        assert_eq!(
            crate::rolling_lockfile_path(dir, &s),
            dir.join("orders.schema.json")
        );
        assert_eq!(
            crate::spec_lockfile_path(dir, &s, false),
            crate::lockfile_path(dir, &s)
        );
        assert_eq!(
            crate::spec_lockfile_path(dir, &s, true),
            crate::rolling_lockfile_path(dir, &s)
        );
    }

    #[test]
    fn lockfiles_match_and_dump_roundtrip() {
        let dir = tmpdir("match");
        let specs = vec![spec("s", "1", false)];
        dump_specs_to_dir(&specs, &dir, false).unwrap();
        assert_lockfiles_match(&specs, &dir, false);
        assert_chain_compatible(&dir);
        // In-place rewrite fails.
        let mut v2 = spec("s", "1", false);
        v2.columns[0].nullable = true;
        let bad = std::panic::catch_unwind(|| assert_lockfiles_match(&[v2], &dir, false));
        assert!(bad.is_err(), "in-place rewrite must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_dump_prunes_superseded_and_assert_enforces() {
        let dir = tmpdir("rolling");
        let v1 = spec("s", "1", false);
        let v2 = spec("s", "2", false);
        // Accumulate first: both version files beside each other,
        // and the rolling assert (not the accumulating one) is the
        // gate that objects to the stale v1.
        dump_specs_to_dir(&[v1], &dir, false).unwrap();
        dump_specs_to_dir(std::slice::from_ref(&v2), &dir, false).unwrap();
        assert!(dir.join("s.v1.schema.json").exists());
        assert_lockfiles_match(std::slice::from_ref(&v2), &dir, false);
        let bad = std::panic::catch_unwind(|| {
            assert_lockfiles_match(std::slice::from_ref(&v2), &dir, true)
        });
        assert!(bad.is_err(), "stale v1 file must fail the rolling gate");

        // Neighbours rolling must never touch: a sealed envelope
        // for the same id/version line, another id's lockfile, a
        // same-id file whose `.v` suffix is not a version, and
        // ordinary data JSON — `<id>.json` is data, not a lockfile.
        std::fs::write(dir.join("s.v1.sealed.json"), "{}").unwrap();
        std::fs::write(dir.join("other.v9.schema.json"), "{}").unwrap();
        std::fs::write(dir.join("s.values.schema.json"), "{}").unwrap();
        std::fs::write(dir.join("s.json"), "{}").unwrap();
        std::fs::write(dir.join("s.values.json"), "{}").unwrap();

        // Rolling dump of v2 writes the stable `s.schema.json` (no version
        // in the name) and prunes every versioned bare file for `s`.
        dump_specs_to_dir(std::slice::from_ref(&v2), &dir, true).unwrap();
        assert!(
            !dir.join("s.v1.schema.json").exists(),
            "superseded v1 pruned"
        );
        assert!(
            !dir.join("s.v2.schema.json").exists(),
            "versioned v2 pruned too"
        );
        assert!(
            dir.join("s.schema.json").exists(),
            "stable rolling file written"
        );
        assert!(dir.join("s.v1.sealed.json").exists(), "sealed file kept");
        assert!(dir.join("other.v9.schema.json").exists(), "other id kept");
        assert!(
            dir.join("s.values.schema.json").exists(),
            "non-version .v file kept after dump"
        );
        assert!(
            dir.join("s.json").exists() && dir.join("s.values.json").exists(),
            "ordinary data JSON kept after dump"
        );
        assert_lockfiles_match(&[v2], &dir, true);
        assert!(
            dir.join("s.values.schema.json").exists(),
            "non-version .v file kept after assert"
        );
        assert!(
            dir.join("s.json").exists() && dir.join("s.values.json").exists(),
            "ordinary data JSON kept after assert"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_assert_fails_on_stale_versioned_file() {
        // With the rolling file itself present and matching, a
        // leftover versioned file for the same id is the failure:
        // the gate reaches its stale scan and names the survivor.
        let dir = tmpdir("rollingstale");
        let v1 = spec("s", "1", false);
        dump_specs_to_dir(std::slice::from_ref(&v1), &dir, true).unwrap();
        assert_lockfiles_match(std::slice::from_ref(&v1), &dir, true);
        std::fs::write(dir.join("s.v1.schema.json"), "{}").unwrap();
        let bad = std::panic::catch_unwind(|| {
            assert_lockfiles_match(std::slice::from_ref(&v1), &dir, true)
        });
        let msg = bad
            .expect_err("stale versioned file must fail the rolling gate")
            .downcast_ref::<String>()
            .expect("panic message")
            .clone();
        assert!(msg.contains("stale rolling lockfile"), "{msg}");
        assert!(msg.contains("s.v1.schema.json"), "{msg}");
        std::fs::remove_file(dir.join("s.v1.schema.json")).unwrap();
        assert_lockfiles_match(std::slice::from_ref(&v1), &dir, true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_and_rolling_ignore_ordinary_data_json() {
        let dir = tmpdir("datajson");
        dump_specs_to_dir(&[spec("s", "1", false)], &dir, false).unwrap();
        // Ordinary data JSON named by id or containing `.v`.
        std::fs::write(dir.join("s.json"), "{}").unwrap();
        std::fs::write(dir.join("s.values.json"), "{}").unwrap();
        std::fs::write(dir.join("orders.values.json"), "{}").unwrap();
        // Subdirectories with lockfile-like names are skipped.
        std::fs::create_dir(dir.join("trap.vX.schema.json")).unwrap();
        std::fs::create_dir(dir.join("s.v9.schema.json")).unwrap();
        assert_chain_compatible(&dir);
        assert!(dir.join("s.json").exists());
        assert!(dir.join("s.values.json").exists());

        // Rolling dump prunes versioned lockfiles only. A rolling id
        // with a letter `.v` segment (`user.views`) is valid here.
        dump_specs_to_dir(&[spec("user.views", "1", false)], &dir, true).unwrap();
        assert!(dir.join("user.views.schema.json").exists());
        dump_specs_to_dir(&[spec("s", "2", false)], &dir, true).unwrap();
        assert!(!dir.join("s.v1.schema.json").exists(), "v1 pruned");
        assert!(dir.join("s.schema.json").exists());
        assert!(dir.join("s.json").exists(), "data JSON kept");
        assert!(dir.join("s.values.json").exists(), "data JSON kept");
        assert!(dir.join("orders.values.json").exists(), "data JSON kept");
        assert!(
            dir.join("user.views.schema.json").exists(),
            "other rolling kept"
        );
        assert_lockfiles_match(&[spec("s", "2", false)], &dir, true);
        assert!(dir.join("s.json").exists(), "data JSON kept after gate");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_gate_rejects_rolling_lockfiles() {
        // The chain gate is accumulate-only: a rolling file in the
        // dir errors by name instead of being skipped and passing.
        let dir = tmpdir("chainrolling");
        dump_specs_to_dir(&[spec("s", "1", false)], &dir, true).unwrap();
        assert!(dir.join("s.schema.json").exists());
        let bad = std::panic::catch_unwind(|| assert_chain_compatible(&dir));
        let msg = bad
            .expect_err("rolling files must fail the chain gate")
            .downcast_ref::<String>()
            .expect("panic message")
            .clone();
        assert!(msg.contains("rolling lockfile s.schema.json"), "{msg}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_dump_rejects_versioned_suffix_id_before_writing() {
        // `orders.v1` as an id: its rolling name `orders.v1.schema.json` is
        // indistinguishable from `orders` at v1, and pruning `orders`
        // would delete it. Rolling dumps reject the id up front;
        // accumulating dumps accept it (`orders.v1.v1.schema.json` parses
        // back unambiguously).
        let dir = tmpdir("rollingcollision");
        let colliding = spec("orders.v1", "1", false);
        let err = dump_specs_to_dir(std::slice::from_ref(&colliding), &dir, true).unwrap_err();
        assert!(
            matches!(err, crate::SealError::InvalidSchema(_)),
            "expected InvalidSchema, got {err}"
        );
        assert_eq!(
            std::fs::read_dir(&dir).unwrap().count(),
            0,
            "rejected dump must touch nothing"
        );
        dump_specs_to_dir(std::slice::from_ref(&colliding), &dir, false).unwrap();
        assert!(dir.join("orders.v1.v1.schema.json").exists());
        let _ = std::fs::remove_dir_all(&dir);

        // A malformed-version tail (`.vx`) is rejected the same way;
        // accumulating still works (`s.vx.v1.schema.json` parses back).
        let dir = tmpdir("rollingbadtail");
        let bad_tail = spec("s.vx", "1", false);
        assert!(dump_specs_to_dir(std::slice::from_ref(&bad_tail), &dir, true).is_err());
        dump_specs_to_dir(std::slice::from_ref(&bad_tail), &dir, false).unwrap();
        assert!(dir.join("s.vx.v1.schema.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assert_lockfiles_match_rejects_bad_spec_sets_up_front() {
        // The gate shares the dump-side spec-set rules: duplicates
        // (either mode) and two rolling versions of one id fail
        // immediately with that reason — not a byte-drift panic
        // telling the caller to re-run a generator that rejects
        // the same input.
        let dir = tmpdir("assertdup");
        let v1 = spec("s", "1", false);
        let v2 = spec("s", "2", false);
        dump_specs_to_dir(std::slice::from_ref(&v2), &dir, true).unwrap();
        let bad = std::panic::catch_unwind(|| {
            assert_lockfiles_match(&[v1.clone(), v2.clone()], &dir, true)
        });
        assert!(bad.is_err(), "two rolling versions of one id must fail");
        let bad = std::panic::catch_unwind(|| {
            assert_lockfiles_match(&[v2.clone(), v2.clone()], &dir, true)
        });
        assert!(bad.is_err(), "duplicate rolling spec must fail");
        let bad = std::panic::catch_unwind(|| {
            assert_lockfiles_match(&[v2.clone(), v2.clone()], &dir, false)
        });
        assert!(
            bad.is_err(),
            "duplicate spec must fail in accumulate mode too"
        );
        // Path safety is part of the shared rules: the gates reject
        // traversal ids up front instead of resolving a path outside
        // `dir` and reading whatever is there.
        let bad = std::panic::catch_unwind(|| {
            assert_lockfiles_match(&[spec("../evil", "1", false)], &dir, false)
        });
        assert!(bad.is_err(), "traversal id must fail the gate up front");
        let bad = std::panic::catch_unwind(|| {
            assert_specs_committed(&[spec("C:evil", "1", false)], &dir, ".", false)
        });
        assert!(bad.is_err(), "drive-prefix id must fail the gate up front");
        assert_lockfiles_match(&[v2], &dir, true);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rolling_dump_rejects_two_versions_of_one_id() {
        let dir = tmpdir("rollingdup");
        let err = dump_specs_to_dir(&[spec("s", "1", false), spec("s", "2", false)], &dir, true);
        assert!(err.is_err(), "rolling dump of v1+v2 must fail");
        assert!(
            !dir.join("s.v1.schema.json").exists()
                && !dir.join("s.v2.schema.json").exists()
                && !dir.join("s.schema.json").exists(),
            "rejected dump writes nothing"
        );
        // The same pair is fine when accumulating.
        let dir2 = tmpdir("rollingdupok");
        dump_specs_to_dir(
            &[spec("s", "1", false), spec("s", "2", false)],
            &dir2,
            false,
        )
        .unwrap();
        assert!(dir2.join("s.v1.schema.json").exists() && dir2.join("s.v2.schema.json").exists());
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&dir2);
    }

    #[test]
    fn chain_rejects_major_step() {
        let dir = tmpdir("chain");
        dump_specs_to_dir(&[spec("s", "1", false)], &dir, false).unwrap();
        let mut v2 = spec("s", "2", false);
        // Valid shape (dump validates), breaking diff: `a` removed.
        v2.columns = vec![ColumnSpec::new("b", LogicalType::Utf8, false, "B.")];
        dump_specs_to_dir(&[v2], &dir, false).unwrap();
        let bad = std::panic::catch_unwind(|| assert_chain_compatible(&dir));
        assert!(bad.is_err(), "removed column across versions must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_skips_non_lockfiles() {
        let dir = tmpdir("skip");
        dump_specs_to_dir(&[spec("s", "1", false)], &dir, false).unwrap();
        // `*.sealed.json` envelopes, extensionless notes, and files without
        // a `.v` version tag are not lockfiles and must be ignored.
        std::fs::write(dir.join("s.v1.sealed.json"), "{}").unwrap();
        std::fs::write(dir.join("notes.txt"), "hello").unwrap();
        std::fs::write(dir.join("unversioned.json"), "{}").unwrap();
        assert_chain_compatible(&dir);
        // A `.v` tag with a non-numeric version is a hard failure.
        std::fs::write(dir.join("s.vX.schema.json"), "{}").unwrap();
        let bad = std::panic::catch_unwind(|| assert_chain_compatible(&dir));
        assert!(bad.is_err(), "non-numeric version must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_rejects_filename_payload_mismatch() {
        let dir = tmpdir("mismatch");
        // Payload id disagrees with the filename id.
        let mut s = spec("other", "1", false);
        std::fs::write(
            dir.join("s.v1.schema.json"),
            serde_json::to_string_pretty(&s).unwrap(),
        )
        .unwrap();
        let bad = std::panic::catch_unwind(|| assert_chain_compatible(&dir));
        assert!(bad.is_err(), "id mismatch must fail");
        // Non-canonical version in the filename (`01`).
        s.id = "s".into();
        std::fs::write(
            dir.join("s.v01.schema.json"),
            serde_json::to_string_pretty(&s).unwrap(),
        )
        .unwrap();
        let _ = std::fs::remove_file(dir.join("s.v1.schema.json"));
        let bad = std::panic::catch_unwind(|| assert_chain_compatible(&dir));
        assert!(bad.is_err(), "non-canonical version must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_lock_verifies_and_detects_drift() {
        let dir = tmpdir("check");
        let path = dir.join("s.v1.sealed.json");
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let expected = spec("s", "1", false);
        // Missing file is an error: verification never writes.
        assert!(check_lock(&path, &expected, &vk).is_err());
        mint_lock(&path, &expected, &sk, "2026-01-01T00:00:00Z").unwrap();
        check_lock(&path, &expected, &vk).unwrap();
        // Drifted expectation fails.
        let mut drifted = expected.clone();
        drifted.columns[0].nullable = true;
        assert!(check_lock(&path, &drifted, &vk).is_err());
        // Minting onto the same file evolves via `seal_next`.
        let mut v2 = expected.clone();
        v2.version = "2".into();
        v2.columns
            .push(ColumnSpec::new("b", LogicalType::Utf8, true, "B."));
        mint_lock(&path, &v2, &sk, "2026-02-01T00:00:00Z").unwrap();
        check_lock(&path, &v2, &vk).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mint_lock_writes_genesis_and_check_lock_verifies() {
        let dir = tmpdir("mintgenesis");
        let path = dir.join("sub").join("s.v1.sealed.json");
        let sk = SigningKey::generate(&mut rand::rng());
        let expected = spec("s", "1", false);
        // Genesis mint creates parent dirs and writes the lockfile.
        mint_lock(&path, &expected, &sk, "2026-01-01T00:00:00Z").unwrap();
        assert!(path.is_file(), "mint must write the lockfile");
        check_lock(&path, &expected, &sk.verifying_key()).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mint_lock_rerun_is_idempotent_and_dump_validates() {
        let dir = tmpdir("mintidem");
        let path = dir.join("s.v1.sealed.json");
        let sk = SigningKey::generate(&mut rand::rng());
        let expected = spec("s", "1", false);
        let first = mint_lock(&path, &expected, &sk, "2026-01-01T00:00:00Z").unwrap();
        let bytes_after_first = std::fs::read_to_string(&path).unwrap();
        // Re-running the generator unchanged (same version AND same
        // timestamp) is a no-op hit, not a seal_next failure.
        let second = mint_lock(&path, &expected, &sk, "2026-01-01T00:00:00Z").unwrap();
        assert_eq!(first.to_json_pretty(), second.to_json_pretty());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), bytes_after_first);
        check_lock(&path, &expected, &sk.verifying_key()).unwrap();

        // A malformed caller timestamp is rejected even though the
        // unchanged-schema hit would otherwise return early.
        assert!(matches!(
            mint_lock(&path, &expected, &sk, "not-a-timestamp").unwrap_err(),
            crate::SealError::BadTimestamp(_)
        ));

        // dump validates before writing: non-canonical version and
        // path-traversal ids are rejected and write nothing.
        assert!(dump_specs_to_dir(&[spec("s", "01", false)], &dir, false).is_err());
        let traversal = spec("../evil", "1", false);
        assert!(dump_specs_to_dir(&[traversal], &dir, false).is_err());
        // Windows escapes (`:` drive prefix / ADS) are rejected too.
        assert!(dump_specs_to_dir(&[spec("C:evil", "1", false)], &dir, false).is_err());
        assert!(dump_specs_to_dir(&[spec("foo:bar", "1", false)], &dir, false).is_err());
        // Duplicate (id, version) pairs must not clobber each other.
        let dup = spec("s", "1", false);
        assert!(dump_specs_to_dir(&[dup.clone(), dup], &dir, false).is_err());
        assert!(
            !dir.parent().unwrap().join("evil.v1.schema.json").exists(),
            "traversal must not escape the dump dir"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn mint_lock_propagates_non_notfound_errors() {
        // A directory where the lockfile should be: `read_to_string` fails
        // with `IsADirectory`, which must surface, never mint.
        let dir = tmpdir("isdir");
        let path = dir.join("sub");
        std::fs::create_dir_all(&path).unwrap();
        let sk = SigningKey::generate(&mut rand::rng());
        assert!(mint_lock(&path, &spec("s", "1", false), &sk, "2026-01-01T00:00:00Z").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_and_unwritable_lockfiles_fail_loudly() {
        let dir = tmpdir("corrupt");
        let sk = SigningKey::generate(&mut rand::rng());
        let expected = spec("s", "1", false);
        // Corrupt bytes: neither verify nor mint-onto can parse them.
        let path = dir.join("s.v1.sealed.json");
        std::fs::write(&path, "{not json").unwrap();
        assert!(check_lock(&path, &expected, &sk.verifying_key()).is_err());
        assert!(mint_lock(&path, &expected, &sk, "2026-01-01T00:00:00Z").is_err());
        // A regular file where the parent dir should be: the write fails.
        let blocker = dir.join("blocker");
        std::fs::write(&blocker, "x").unwrap();
        let nested = blocker.join("s.v1.sealed.json");
        assert!(mint_lock(&nested, &expected, &sk, "2026-01-01T00:00:00Z").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn mint_lock_reports_unwritable_paths() {
        // Read-only dirs make persistence fail: first at directory
        // creation, then at file write. Unix-only: Windows ignores the
        // read-only bit on directories, and coverage uploads from ubuntu.
        // Permission restoration is Drop-guarded so a panicking assert
        // can never leave a 0o555 directory behind in temp_dir().
        use std::os::unix::fs::PermissionsExt as _;
        struct PermRestore {
            path: std::path::PathBuf,
        }
        impl Drop for PermRestore {
            fn drop(&mut self) {
                let _ =
                    std::fs::set_permissions(&self.path, std::fs::Permissions::from_mode(0o755));
            }
        }
        let dir = tmpdir("readonly");
        let sk = SigningKey::generate(&mut rand::rng());
        let expected = spec("s", "1", false);
        let ro = dir.join("ro");
        std::fs::create_dir_all(&ro).unwrap();
        let restore = PermRestore { path: ro.clone() };
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o555)).unwrap();
        if std::fs::write(ro.join("probe"), "x").is_ok() {
            // Running as root: permission bits do not apply; skip.
            // Drop the guard first so 0o755 is restored before cleanup.
            drop(restore);
            let _ = std::fs::remove_file(ro.join("probe"));
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        let deep = ro.join("sub").join("s.v1.sealed.json");
        assert!(mint_lock(&deep, &expected, &sk, "2026-01-01T00:00:00Z").is_err());
        let flat = ro.join("s.v1.sealed.json");
        assert!(mint_lock(&flat, &expected, &sk, "2026-01-01T00:00:00Z").is_err());
        drop(restore);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lockfiles_match_rejects_missing_and_garbage() {
        let dir = tmpdir("matchfail");
        let specs = vec![spec("s", "1", false)];
        let bad = std::panic::catch_unwind(|| assert_lockfiles_match(&specs, &dir, false));
        assert!(bad.is_err(), "missing lockfile must fail");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("s.v1.schema.json"), "{not json}\n").unwrap();
        let bad = std::panic::catch_unwind(|| assert_lockfiles_match(&specs, &dir, false));
        assert!(bad.is_err(), "unparsable lockfile must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_lock_with_store_matches_and_rejects() {
        let dir = tmpdir("store");
        let sk = SigningKey::generate(&mut rand::rng());
        let vk = sk.verifying_key();
        let key_id = crate::key_id_for(&vk);
        let store_dir = dir.join("trusted_keys");
        std::fs::create_dir_all(&store_dir).unwrap();
        std::fs::write(
            store_dir.join(format!("{key_id}.pub.hex")),
            hex::encode(vk.as_bytes()),
        )
        .unwrap();
        std::fs::write(
            store_dir.join("keys.json"),
            serde_json::json!({"keys": [{
                "key_id": key_id,
                "algorithm": "ed25519",
                "scope": ["s"],
                "status": "active",
                "origin": "test",
                "pubkey_file": format!("{key_id}.pub.hex"),
            }]})
            .to_string(),
        )
        .unwrap();
        let store = TrustStore::load(&store_dir).unwrap();
        let expected = spec("s", "1", false);
        let sealed = SealedFile::seal(
            expected.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        let got = check_lock_with_store(&store, sealed, &expected).unwrap();
        assert_eq!(got.canonical_bytes(), expected.canonical_bytes());
        // Wrong expectation fails.
        let mut other = expected.clone();
        other.columns[0].nullable = true;
        let sealed2 = SealedFile::seal(
            expected.clone(),
            &sk,
            SchemaMetadata::default(),
            "2026-01-01T00:00:00Z",
        )
        .unwrap();
        assert!(check_lock_with_store(&store, sealed2, &other).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn assert_struct_conforms_accepts_and_rejects() {
        let good = spec("s", "1", false);
        let sample = serde_json::json!({"a": "x"});
        assert_struct_conforms(&good, &sample);
        // Undeclared key fails closed-world.
        let bad = serde_json::json!({"a": "x", "sneaky": 1});
        let failed = std::panic::catch_unwind(|| assert_struct_conforms(&good, &bad));
        assert!(
            failed.is_err(),
            "extra key must fail assert_struct_conforms"
        );
        // Unsealable specs fail before the sample is even checked.
        let mut invalid = spec("s", "1", false);
        invalid.columns.push(crate::ColumnSpec::new(
            "a",
            crate::LogicalType::Utf8,
            true,
            "A.",
        ));
        let failed = std::panic::catch_unwind(|| assert_struct_conforms(&invalid, &sample));
        assert!(
            failed.is_err(),
            "invalid spec must fail assert_struct_conforms"
        );
    }

    #[test]
    fn assert_struct_conforms_rejects_unserializable_sample() {
        // A serializer that always fails covers the serialize-failure
        // panic in `assert_struct_conforms` (message-asserted so the test
        // cannot pass via the strict-validation panic below it).
        struct Boom;
        impl serde::Serialize for Boom {
            fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
                Err(serde::ser::Error::custom("boom"))
            }
        }
        let spec = spec("s", "1", false);
        let failed = std::panic::catch_unwind(|| assert_struct_conforms(&spec, &Boom));
        let msg = failed.expect_err("unserializable sample must fail");
        let msg = msg.downcast_ref::<String>().expect("panic message");
        assert!(msg.contains("serialize s sample"), "{msg}");
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns git via std::process::Command; Miri cannot execute subprocesses"
    )]
    fn specs_committed_skips_gitignored_subdir() {
        // Gitignored trees under an ancestor `.git` (e.g. `target/`
        // output): `git check-ignore` reports them ignored, so commit
        // binding skips instead of flagging untracked lockfiles. Without
        // the skip, the untracked dump below would fail the status gate.
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let outer = tmpdir("gitignored");
        let out = std::process::Command::new("git")
            .args(["init"])
            .current_dir(&outer)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git init must succeed");
        std::fs::write(outer.join(".gitignore"), "ignored/\n").unwrap();
        let ignored = outer.join("ignored");
        std::fs::create_dir_all(&ignored).unwrap();
        let specs = vec![spec("s", "1", false)];
        dump_specs_to_dir(&specs, &ignored, false).unwrap();
        assert_specs_committed(&specs, &ignored, ".", false);
        let _ = std::fs::remove_dir_all(&outer);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns git via std::process::Command; Miri cannot execute subprocesses"
    )]
    fn specs_committed_skips_bare_repo() {
        // Bare repos are not worktrees: `rev-parse --is-inside-work-tree`
        // prints `false`, so commit binding skips.
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let bare = tmpdir("barerepo");
        let out = std::process::Command::new("git")
            .args(["init", "--bare"])
            .current_dir(&bare)
            .output()
            .expect("git runs");
        assert!(out.status.success(), "git init --bare must succeed");
        let specs = vec![spec("s", "1", false)];
        assert_specs_committed(&specs, &bare, ".", false);
        let _ = std::fs::remove_dir_all(&bare);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns git via std::process::Command; Miri cannot execute subprocesses"
    )]
    fn specs_committed_fails_closed_on_unreadable_git() {
        // A corrupt `.git` (gitfile format error, not "not a git
        // repository") must panic, never skip: unknown git failures are
        // fail-closed.
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tmpdir("badgit");
        std::fs::write(dir.join(".git"), "garbage").unwrap();
        let specs = vec![spec("s", "1", false)];
        let bad = std::panic::catch_unwind(|| assert_specs_committed(&specs, &dir, ".", false));
        assert!(bad.is_err(), "unreadable .git must fail, never skip");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns git via std::process::Command; Miri cannot execute subprocesses"
    )]
    fn specs_committed_skips_without_git_worktree() {
        // Tarball / container builds: no `.git`, no commit to bind; must
        // skip, never fail. `assert_specs_committed` returns normally.
        let dir = tmpdir("nogit");
        let specs = vec![spec("s", "1", false)];
        dump_specs_to_dir(&specs, &dir, false).unwrap();
        assert_specs_committed(&specs, &dir, ".", false);
        // Bogus paths fail closed: they never count as "no worktree".
        let missing = dir.join("does-not-exist");
        let bad = std::panic::catch_unwind(|| assert_specs_committed(&specs, &missing, ".", false));
        assert!(bad.is_err(), "missing repo_dir must fail, never skip");
        let _ = std::fs::remove_dir_all(&dir);
        // Packaged trees (`.cargo_vcs_info.json`) under an ancestor `.git`
        // skip before climbing: `cargo package` output has no commit to bind.
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let outer = tmpdir("pkgouter");
        let run_outer = |args: &[&str]| {
            std::process::Command::new("git")
                .args(args)
                .current_dir(&outer)
                .output()
                .expect("git runs")
        };
        run_outer(&["init"]);
        let packaged = outer.join("target").join("package").join("demo-0.2.1");
        std::fs::create_dir_all(&packaged).unwrap();
        std::fs::write(packaged.join(".cargo_vcs_info.json"), "{}").unwrap();
        dump_specs_to_dir(&specs, &packaged, false).unwrap();
        assert_specs_committed(&specs, &packaged, ".", false);
        let _ = std::fs::remove_dir_all(&outer);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns git via std::process::Command; Miri cannot execute subprocesses"
    )]
    fn specs_committed_passes_in_clean_repo_and_fails_when_dirty() {
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tmpdir("gitrepo");
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "test"]);
        let specs = vec![spec("s", "1", false)];
        let subdir = "schemas";
        dump_specs_to_dir(&specs, &dir.join(subdir), false).unwrap();
        run(&["add", "."]);
        // `-c commit.gpgsign=false` plus `--no-verify`: host-global signing
        // config and hooks must never break this hermetic repo.
        run(&[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--no-verify",
            "-m",
            "locks",
        ]);
        assert_specs_committed(&specs, &dir, subdir, false);
        // Dirty the lockfile: the gate must fail.
        std::fs::write(
            dir.join(subdir).join("s.v1.schema.json"),
            "{\"tampered\": true}\n",
        )
        .unwrap();
        let bad = std::panic::catch_unwind(|| assert_specs_committed(&specs, &dir, subdir, false));
        assert!(bad.is_err(), "dirty lockfile must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    #[cfg_attr(
        miri,
        ignore = "spawns git via std::process::Command; Miri cannot execute subprocesses"
    )]
    fn specs_committed_rolling_resolves_stable_filename() {
        // Rolling parity: a rolling dump commits `s.schema.json`; only the
        // rolling committed-gate finds it (the accumulate gate looks
        // for `s.v1.schema.json` and must fail).
        if std::process::Command::new("git")
            .arg("--version")
            .output()
            .is_err()
        {
            return;
        }
        let dir = tmpdir("gitrolling");
        let run = |args: &[&str]| {
            let out = std::process::Command::new("git")
                .args(args)
                .current_dir(&dir)
                .output()
                .expect("git runs");
            assert!(
                out.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        };
        run(&["init"]);
        run(&["config", "user.email", "test@example.com"]);
        run(&["config", "user.name", "test"]);
        let specs = vec![spec("s", "1", false)];
        let subdir = "schemas";
        dump_specs_to_dir(&specs, &dir.join(subdir), true).unwrap();
        assert!(dir.join(subdir).join("s.schema.json").exists());
        run(&["add", "."]);
        run(&[
            "-c",
            "commit.gpgsign=false",
            "commit",
            "--no-verify",
            "-m",
            "locks",
        ]);
        assert_specs_committed(&specs, &dir, subdir, true);
        let bad = std::panic::catch_unwind(|| assert_specs_committed(&specs, &dir, subdir, false));
        assert!(
            bad.is_err(),
            "accumulate gate must not find the rolling file"
        );
        std::fs::write(
            dir.join(subdir).join("s.schema.json"),
            "{\"tampered\": true}\n",
        )
        .unwrap();
        let bad = std::panic::catch_unwind(|| assert_specs_committed(&specs, &dir, subdir, true));
        assert!(bad.is_err(), "dirty rolling lockfile must fail");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
