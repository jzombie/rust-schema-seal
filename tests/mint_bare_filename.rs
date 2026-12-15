//! Bare-filename `mint_lock` coverage, isolated in its own test binary.
//!
//! A bare filename (`s.v1.sealed.json`) has an empty parent, so `mint_lock`
//! skips directory creation and writes into the process working directory.
//! That requires `set_current_dir`, which mutates CWD for the whole process
//! and is therefore unsound inside the multi-threaded `--lib` unit-test
//! binary. This file holds exactly one test so no sibling thread can share
//! the excursion; each integration target is its own process, so parallel
//! `cargo test` workers are unaffected.

use schema_seal::testing::mint_lock;
use schema_seal::{ColumnSpec, LogicalType, SealedFile, SigningKey, TableSchema};

#[test]
fn mint_lock_handles_bare_filename() {
    let dir = std::env::temp_dir().join(format!("schema-seal-bare-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    struct CwdRestore {
        prev: std::path::PathBuf,
    }
    impl Drop for CwdRestore {
        fn drop(&mut self) {
            let _ = std::env::set_current_dir(&self.prev);
        }
    }
    let prev = std::env::current_dir().unwrap();
    std::env::set_current_dir(&dir).unwrap();
    let _restore = CwdRestore { prev };
    let expected = TableSchema {
        id: "s".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("a", LogicalType::Utf8, false, "A.")],
    };
    let sk = SigningKey::generate(&mut rand::rng());
    let bare = std::path::Path::new("s.v1.sealed.json");
    mint_lock(bare, &expected, &sk, "2026-01-01T00:00:00Z").unwrap();
    assert!(bare.is_file(), "bare filename must write into CWD");
    let raw = std::fs::read_to_string(bare).unwrap();
    let sealed = SealedFile::from_json(&raw).unwrap();
    let got = sealed
        .verify_into_schema(&sk.verifying_key())
        .expect("fresh bare mint must verify");
    assert_eq!(got.canonical_bytes(), expected.canonical_bytes());
    drop(_restore);
    let _ = std::fs::remove_dir_all(&dir);
}
