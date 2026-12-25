//! Empty-path `mint_lock` coverage, isolated in its own test binary.
//!
//! An empty path has no file name, so the atomic writer falls back to
//! a generic temp name in the process working directory before the
//! rename onto `""` fails. That transient write must not litter the
//! repository working tree (and must not depend on it being writable),
//! so — like `mint_bare_filename` — this file holds exactly one test
//! that chdirs into a temp directory for the excursion.

use schema_seal::{mint_lock, ColumnSpec, LogicalType, SealError, SigningKey, TableSchema};

#[test]
fn mint_lock_rejects_empty_path_without_panic_or_litter() {
    let dir = std::env::temp_dir().join(format!("schema-seal-empty-path-{}", std::process::id()));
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
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let err = mint_lock(
        std::path::Path::new(""),
        &expected,
        &sk,
        "2026-01-01T00:00:00Z",
    )
    .unwrap_err();
    assert!(matches!(err, SealError::Io(_)), "expected Io, got {err}");
    let litter: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".lockfile.tmp"))
        .collect();
    assert!(litter.is_empty(), "temp litter leaked: {litter:?}");

    drop(_restore);
    let _ = std::fs::remove_dir_all(&dir);
}
