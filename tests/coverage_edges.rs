//! Edge-branch coverage for the core (feature-independent) surface:
//! `diff` structural-defect diagnostics, `verify_chain` continuity
//! errors, bounded type labels, and renderer truncation paths. These
//! branches are reachable only with hand-built defective schemas or
//! mismatched chains, so they live outside the happy-path suites.

use schema_seal::{
    arrow_type_name, dump_specs_to_dir, lockfile_path, mint_lock, schema_to_markdown,
    schema_to_svg, verify_chain, ColumnSpec, Compatibility, LogicalType, SchemaMetadata, SealError,
    SealedFile, SigningKey, TableSchema, TrustStore, Validator, MAX_NESTING_DEPTH,
};

fn col(name: &str, lt: LogicalType, nullable: bool) -> ColumnSpec {
    ColumnSpec::new(name, lt, nullable, "T.")
}

fn spec(id: &str, version: &str, columns: Vec<ColumnSpec>) -> TableSchema {
    TableSchema {
        id: id.into(),
        version: version.into(),
        description: None,
        order_significant: true,
        columns,
    }
}

fn deep_list(layers: usize) -> LogicalType {
    let mut lt = LogicalType::Utf8;
    for _ in 0..layers {
        lt = LogicalType::List {
            element: Box::new(lt),
        };
    }
    lt
}

fn deep_map(layers: usize) -> LogicalType {
    let mut lt = LogicalType::Utf8;
    for _ in 0..layers {
        lt = LogicalType::Map {
            value: Box::new(lt),
            nullable: false,
        };
    }
    lt
}

fn major_contains(old: &TableSchema, new: &TableSchema, needle: &str) {
    match schema_seal::diff(old, new) {
        Compatibility::Major { breaking } => assert!(
            breaking.iter().any(|b| b.contains(needle)),
            "expected a breaking reason containing {needle:?}, got {breaking:?}"
        ),
        other => panic!("expected Major containing {needle:?}, got {other:?}"),
    }
}

#[test]
fn diff_reports_id_version_and_column_defects() {
    let a = vec![col("a", LogicalType::Utf8, false)];
    // Unclean / non-canonical `new` identity fields.
    major_contains(
        &spec("demo", "1", a.clone()),
        &spec(" demo", "1", a.clone()),
        "new id must be non-empty",
    );
    major_contains(
        &spec("demo", "1", a.clone()),
        &spec("demo", "01", a.clone()),
        "new version must be canonical",
    );
    // Unclean column names on either side.
    major_contains(
        &spec("demo", "1", vec![col(" a", LogicalType::Utf8, false)]),
        &spec("demo", "1", a.clone()),
        "unclean column name in old schema",
    );
    major_contains(
        &spec("demo", "1", a.clone()),
        &spec("demo", "1", vec![col(" a", LogicalType::Utf8, false)]),
        "unclean column name in new schema",
    );
    // Duplicate column name in the old schema.
    major_contains(
        &spec(
            "demo",
            "1",
            vec![
                col("a", LogicalType::Utf8, false),
                col("a", LogicalType::Utf8, false),
            ],
        ),
        &spec("demo", "1", a),
        "duplicate column `a` in old schema",
    );
}

#[test]
fn diff_reports_nesting_defects() {
    let plain = spec("demo", "1", vec![col("a", LogicalType::Utf8, false)]);
    // Over-deep top-level list on either side.
    let deep = deep_list(MAX_NESTING_DEPTH + 1);
    major_contains(
        &spec("demo", "1", vec![col("a", deep.clone(), false)]),
        &plain,
        "nested list `a` depth 17 exceeds max 16 in old schema",
    );
    major_contains(
        &plain,
        &spec("demo", "1", vec![col("a", deep, false)]),
        "nested list `a` depth 17 exceeds max 16 in new schema",
    );
    // Unclean nested field name inside a table.
    major_contains(
        &spec(
            "demo",
            "1",
            vec![col(
                "t",
                LogicalType::Table {
                    fields: vec![col(" x", LogicalType::Utf8, true)],
                },
                true,
            )],
        ),
        &spec("demo", "1", vec![col("a", LogicalType::Utf8, false)]),
        "unclean nested field name in table `t` in old schema",
    );
    // Over-deep list nested inside a table field.
    major_contains(
        &spec(
            "demo",
            "1",
            vec![col(
                "t",
                LogicalType::Table {
                    fields: vec![col("x", deep_list(MAX_NESTING_DEPTH + 1), true)],
                },
                true,
            )],
        ),
        &plain,
        "nested list `t.x` depth 18 exceeds max 16 in old schema",
    );
    // Unclean nested fields are skipped by the nested-field diff while
    // the clean sibling's type change still reports.
    let old_t = LogicalType::Table {
        fields: vec![
            col("x", LogicalType::Utf8, true),
            col(" y", LogicalType::Utf8, true),
        ],
    };
    let new_t = LogicalType::Table {
        fields: vec![
            col("x", LogicalType::Int64, true),
            col(" y", LogicalType::Int64, true),
        ],
    };
    major_contains(
        &spec("demo", "1", vec![col("t", old_t, true)]),
        &spec("demo", "1", vec![col("t", new_t, true)]),
        "column `t.x` type changed",
    );
}

fn seal(sk: &SigningKey, id: &str, version: &str, sealed_at: &str) -> SealedFile {
    SealedFile::seal(
        spec(id, version, vec![col("a", LogicalType::Utf8, false)]),
        sk,
        SchemaMetadata::default(),
        sealed_at,
    )
    .unwrap()
}

#[test]
fn verify_chain_rejects_empty_id_change_and_stale_timestamp() {
    let sk = SigningKey::from_bytes(&[7u8; 32]);
    let vk = sk.verifying_key();

    let err = verify_chain(&[], &vk).unwrap_err();
    assert!(matches!(err, SealError::InvalidSchema(_)), "{err}");
    assert!(err.to_string().contains("empty chain"), "{err}");

    let first = seal(&sk, "demo", "1", "2026-01-01T00:00:00Z");
    let other_id = seal(&sk, "other", "2", "2026-01-02T00:00:00Z");
    let err = verify_chain(&[first.clone(), other_id], &vk).unwrap_err();
    assert!(
        matches!(err, SealError::IdChanged { .. }),
        "expected IdChanged, got {err}"
    );

    let stale = seal(&sk, "demo", "2", "2026-01-01T00:00:00Z");
    let err = verify_chain(&[first, stale], &vk).unwrap_err();
    assert!(
        matches!(err, SealError::StaleTimestamp { .. }),
        "expected StaleTimestamp, got {err}"
    );
}

#[test]
fn bounded_type_labels_truncate_deep_lists() {
    let deep = deep_list(MAX_NESTING_DEPTH + 4);
    assert!(deep.as_str().contains("list(...)"), "{}", deep.as_str());
    assert!(
        arrow_type_name(&deep).contains("List(...)"),
        "{}",
        arrow_type_name(&deep)
    );

    // Maps cap the same way in both renderers: past the bound the
    // value renders as the explicit `map(...)` / `Map(...)`
    // placeholder instead of recursing or cutting mid-token.
    let deep_map = deep_map(MAX_NESTING_DEPTH + 4);
    assert!(
        deep_map.as_str().contains("map(...)"),
        "{}",
        deep_map.as_str()
    );
    assert!(
        arrow_type_name(&deep_map).contains("Map(...)"),
        "{}",
        arrow_type_name(&deep_map)
    );
}

#[test]
fn custom_params_non_map_rejects_with_expecting_message() {
    let err = serde_json::from_value::<LogicalType>(
        serde_json::json!({"custom": {"name": "cik", "params": 5}}),
    )
    .unwrap_err();
    assert!(err.to_string().contains("unique"), "{err}");
}

#[test]
fn validator_compiles_and_debugs() {
    let s = spec("demo", "1", vec![col("a", LogicalType::Utf8, false)]);
    let validator = s.validator().unwrap();
    assert_eq!(validator.spec().id, "demo");
    let debug = format!("{validator:?}");
    assert!(debug.contains("Validator"), "{debug}");
    assert!(debug.contains("demo"), "{debug}");
    assert!(debug.contains("fingerprint"), "{debug}");
    // `TableSchema::validator()` is the strict shortcut.
    let strict = Validator::strict(&s).unwrap();
    assert_eq!(validator.fingerprint_hex(), strict.fingerprint_hex());
    assert_eq!(validator.mode(), strict.mode());
}

#[test]
fn renderers_truncate_long_labels_and_deep_lists() {
    // SVG: a custom type name whose 56-byte truncation boundary lands
    // inside a multi-byte char, plus a table with more than 4 fields.
    let mut long_name = "a".repeat(54);
    long_name.push('é');
    long_name.push_str("bcdefghij");
    let wide_table = LogicalType::Table {
        fields: (0..6)
            .map(|i| col(&format!("f{i}"), LogicalType::Utf8, true))
            .collect(),
    };
    let s = spec(
        "demo",
        "1",
        vec![
            col("wide", wide_table, true),
            col("custom", LogicalType::custom(long_name), true),
        ],
    );
    let svg = schema_to_svg(&s);
    assert!(svg.contains('…'), "long labels must truncate with ellipsis");

    // Markdown: a list nested under 16 tables exhausts the type-label
    // budget and renders the `list(...)` placeholder.
    let mut lt = LogicalType::List {
        element: Box::new(LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        }),
    };
    for i in 0..MAX_NESTING_DEPTH {
        lt = LogicalType::Table {
            fields: vec![col(&format!("t{i}"), lt, true)],
        };
    }
    let deep = spec("demo", "1", vec![col("t0", lt, true)]);
    let md = schema_to_markdown(&deep);
    assert!(md.contains("list(...)"), "{md}");
}

#[test]
fn dump_specs_reports_rename_failure_without_litter() {
    // The lockfile path already exists as a directory: the atomic
    // sibling temp file writes fine, but the rename onto it must
    // fail as `Io` and the temp file must be cleaned up.
    let dir =
        std::env::temp_dir().join(format!("schema-seal-coverage-dump-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let s = spec("demo", "1", vec![col("a", LogicalType::Utf8, false)]);
    std::fs::create_dir_all(lockfile_path(&dir, &s)).unwrap();
    let err = dump_specs_to_dir(&[s], &dir).unwrap_err();
    assert!(matches!(err, SealError::Io(_)), "expected Io, got {err}");
    let entries: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(entries.len(), 1, "temp litter leaked: {entries:?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mint_lock_rejects_empty_path_without_panic_or_litter() {
    // An empty path has no file name: the atomic writer falls back
    // to a generic temp name, the rename onto "" fails as `Io`,
    // and the temp file is removed instead of leaking into CWD.
    let s = spec("demo", "1", vec![col("a", LogicalType::Utf8, false)]);
    let sk = SigningKey::from_bytes(&[9u8; 32]);
    let err = mint_lock(std::path::Path::new(""), &s, &sk, "2026-01-01T00:00:00Z").unwrap_err();
    assert!(matches!(err, SealError::Io(_)), "expected Io, got {err}");
    let litter: Vec<_> = std::fs::read_dir(".")
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(".lockfile.tmp"))
        .collect();
    assert!(litter.is_empty(), "temp litter leaked: {litter:?}");
}

#[test]
fn trust_store_reports_missing_keys_manifest() {
    let dir =
        std::env::temp_dir().join(format!("schema-seal-coverage-trust-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let err = TrustStore::load(&dir).map(|_| ()).unwrap_err();
    assert!(err.to_string().contains("keys.json: missing"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
