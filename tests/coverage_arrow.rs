//! Edge-branch coverage for the Arrow surface: every `MetadataMap`
//! source shape, the `to_arrow_field` default converter, the
//! strict-unordered duplicate-field guard, and the
//! `build_record_batch` assembly failures that schema validation
//! cannot reach. Gated on the `arrow` feature like the code it covers.

#![cfg(feature = "arrow")]

use schema_seal::{
    arrow_schema::DataType, to_arrow_field, to_arrow_schema, ColumnSpec, LogicalType, Stamped,
    TableSchema, Validate, Validator,
};

#[test]
fn random_logical_types_convert_or_reject_never_panic() {
    // Fixed-seed fuzz over the Arrow converter: random Table/List/Map
    // trees (past MAX_NESTING_DEPTH included) must map, reject over-depth
    // cleanly, or fail schema construction — never panic or recurse away.
    use rand::{rngs::StdRng, RngExt, SeedableRng};
    use schema_seal::{arrow_type_name, to_arrow_type};

    fn gen_type(rng: &mut StdRng, depth: usize) -> LogicalType {
        if depth <= schema_seal::MAX_NESTING_DEPTH + 2 && rng.random_bool(0.4) {
            return match rng.random_range(0..=2) {
                0 => LogicalType::Table {
                    fields: vec![ColumnSpec::new(
                        "f",
                        gen_type(rng, depth + 1),
                        rng.random_bool(0.5),
                        "F.",
                    )],
                },
                1 => LogicalType::List {
                    element: Box::new(gen_type(rng, depth + 1)),
                },
                _ => LogicalType::Map {
                    nullable: rng.random_bool(0.3),
                    value: Box::new(gen_type(rng, depth + 1)),
                },
            };
        }
        match rng.random_range(0..=4) {
            0 => LogicalType::Utf8,
            1 => LogicalType::UInt64,
            2 => LogicalType::Float32,
            3 => LogicalType::custom("tag"),
            _ => LogicalType::Boolean,
        }
    }

    let mut rng = StdRng::seed_from_u64(0xA11CE);
    for _ in 0..500 {
        let lt = gen_type(&mut rng, 0);
        assert!(!lt.as_str().is_empty());
        assert!(!arrow_type_name(&lt).is_empty());
        let mapped = to_arrow_type(&lt);
        let spec = TableSchema {
            id: "fz".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new("c", lt, true, "C.")],
        };
        if let Ok(arrow_schema) = to_arrow_schema(&spec) {
            assert!(mapped.is_ok(), "schema mapping and type mapping agree");
            if let Ok(validator) = Validator::strict(&spec) {
                validator
                    .with_stamp(schema_seal::StampPolicy::Ignore)
                    .validate(&arrow_schema)
                    .expect("to_arrow_schema output must validate");
            }
        }
    }
}

#[test]
fn arrow_map_schema_tolerates_producer_names_sorted_and_open_evolution() {
    use schema_seal::arrow_schema::{DataType, Field, Schema as ArrowSchema};
    use schema_seal::StampPolicy;

    // Required-value map: alternate producer spellings and sorted
    // maps validate; a nullable value field does not.
    let spec = TableSchema {
        id: "maps".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![col(
            "languages",
            LogicalType::Map {
                value: Box::new(LogicalType::UInt64),
                nullable: false,
            },
            true,
        )],
    };
    let validator = Validator::strict(&spec)
        .unwrap()
        .with_stamp(StampPolicy::Ignore);
    for (entries, key, value, sorted) in [
        ("entries", "key", "value", false),
        ("key_value", "keys", "values", true),
    ] {
        let field = Field::new_map(
            "languages",
            entries,
            Field::new(key, DataType::Utf8, false),
            Field::new(value, DataType::UInt64, false),
            sorted,
            true,
        );
        validator
            .validate(&ArrowSchema::new(vec![field]))
            .unwrap_or_else(|e| panic!("{entries}/{key}/{value} sorted={sorted}: {e}"));
    }
    let bad_value = Field::new_map(
        "languages",
        "key_value",
        Field::new("keys", DataType::Utf8, false),
        Field::new("values", DataType::UInt64, true),
        true,
        true,
    );
    assert!(validator
        .validate(&ArrowSchema::new(vec![bad_value]))
        .is_err());

    // Open mode recurses into Map<Table> values: extra reader-side
    // struct fields and omitted nullable fields are tolerated;
    // strict mode rejects both.
    let open_spec = TableSchema {
        columns: vec![col(
            "m",
            LogicalType::Map {
                value: Box::new(LogicalType::Table {
                    fields: vec![
                        col("street", LogicalType::Utf8, true),
                        col("zip", LogicalType::Utf8, false),
                    ],
                }),
                nullable: false,
            },
            true,
        )],
        ..spec.clone()
    };
    let open = Validator::open(&open_spec)
        .unwrap()
        .with_stamp(StampPolicy::Ignore);
    let strict = Validator::strict(&open_spec)
        .unwrap()
        .with_stamp(StampPolicy::Ignore);
    let with_extra = Field::new_map(
        "m",
        "key_value",
        Field::new("keys", DataType::Utf8, false),
        Field::new(
            "values",
            DataType::Struct(
                vec![
                    Field::new("street", DataType::Utf8, true),
                    Field::new("zip", DataType::Utf8, false),
                    Field::new("future", DataType::Utf8, true),
                ]
                .into(),
            ),
            false,
        ),
        true,
        true,
    );
    let schema = ArrowSchema::new(vec![with_extra]);
    open.validate(&schema).unwrap();
    assert!(strict.validate(&schema).is_err());

    let missing_nullable = Field::new_map(
        "m",
        "entries",
        Field::new("key", DataType::Utf8, false),
        Field::new(
            "value",
            DataType::Struct(vec![Field::new("zip", DataType::Utf8, false)].into()),
            false,
        ),
        false,
        true,
    );
    let schema = ArrowSchema::new(vec![missing_nullable]);
    open.validate(&schema).unwrap();
    assert!(strict.validate(&schema).is_err());
}

/// Validate a one-column spec carrying `lt` against a hand-built
/// Arrow field of `dt` (stamp ignored), returning the rendered
/// failure. Drives the structural matcher's error branches, which
/// `to_arrow_schema` output (always well-formed) cannot reach.
fn validate_one(lt: LogicalType, dt: DataType, open: bool) -> Result<(), String> {
    use schema_seal::arrow_schema::{Field, Schema as ArrowSchema};
    use schema_seal::StampPolicy;
    let spec = TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![col("c", lt, true)],
    };
    let validator = if open {
        Validator::open(&spec).unwrap()
    } else {
        Validator::strict(&spec).unwrap()
    };
    validator
        .with_stamp(StampPolicy::Ignore)
        .validate(&ArrowSchema::new(vec![Field::new("c", dt, true)]))
        .map_err(|e| e.to_string())
}

fn struct_dt(fields: Vec<(&str, DataType, bool)>) -> DataType {
    use schema_seal::arrow_schema::{DataType as Dt, Field};
    Dt::Struct(
        fields
            .into_iter()
            .map(|(name, dt, nullable)| Field::new(name, dt, nullable))
            .collect::<Vec<_>>()
            .into(),
    )
}

fn map_dt(entries_name: &str, entries_nullable: bool, entries_dt: DataType) -> DataType {
    use schema_seal::arrow_schema::{DataType as Dt, Field};
    use std::sync::Arc;
    Dt::Map(
        Arc::new(Field::new(entries_name, entries_dt, entries_nullable)),
        false,
    )
}

#[test]
fn schema_validation_rejects_table_dtype_mismatches_strict_and_open() {
    use schema_seal::arrow_schema::DataType;

    let table = || LogicalType::Table {
        fields: vec![
            col("a", LogicalType::Utf8, false),
            col("b", LogicalType::Int64, true),
        ],
    };
    let good = || {
        struct_dt(vec![
            ("a", DataType::Utf8, false),
            ("b", DataType::Int64, true),
        ])
    };

    // Wrong container kind.
    let err = validate_one(table(), DataType::Utf8, false).unwrap_err();
    assert!(err.contains("expected Struct"), "{err}");

    // Strict: field name and nullability mismatches.
    let err = validate_one(
        table(),
        struct_dt(vec![
            ("x", DataType::Utf8, false),
            ("b", DataType::Int64, true),
        ]),
        false,
    )
    .unwrap_err();
    assert!(err.contains("expected field `a`, got `x`"), "{err}");

    let err = validate_one(
        table(),
        struct_dt(vec![
            ("a", DataType::Utf8, true),
            ("b", DataType::Int64, true),
        ]),
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("`c.a` nullability mismatch (expected field nullable=false, got true)"),
        "{err}"
    );

    // Open: missing required, duplicate, nullability, out of order.
    let err =
        validate_one(table(), struct_dt(vec![("b", DataType::Int64, true)]), true).unwrap_err();
    assert!(err.contains("`a` exactly once: not found"), "{err}");

    let err = validate_one(
        table(),
        struct_dt(vec![
            ("a", DataType::Utf8, false),
            ("a", DataType::Utf8, false),
            ("b", DataType::Int64, true),
        ]),
        true,
    )
    .unwrap_err();
    assert!(err.contains("`a` exactly once: duplicate field"), "{err}");

    let err = validate_one(
        table(),
        struct_dt(vec![
            ("a", DataType::Utf8, true),
            ("b", DataType::Int64, true),
        ]),
        true,
    )
    .unwrap_err();
    assert!(err.contains("`c.a` nullability mismatch"), "{err}");

    let err = validate_one(
        table(),
        struct_dt(vec![
            ("b", DataType::Int64, true),
            ("a", DataType::Utf8, false),
        ]),
        true,
    )
    .unwrap_err();
    assert!(err.contains("`c.b` out of order"), "{err}");

    // The well-formed shape still validates in both modes.
    validate_one(table(), good(), false).unwrap();
    validate_one(table(), good(), true).unwrap();
}

#[test]
fn nesting_depth_boundary_agrees_across_entry_points() {
    // Depth is 1-based (outermost container = depth 1): exactly
    // `MAX_NESTING_DEPTH` (16) nested containers must be accepted
    // by spec validation, Arrow conversion, and Arrow schema
    // validation alike; 17 must be rejected at every one of them.
    // Guards against off-by-one drift between the walkers.
    use schema_seal::{to_arrow_type, MAX_NESTING_DEPTH};

    fn list_n(n: usize) -> LogicalType {
        let mut lt = LogicalType::Utf8;
        for _ in 0..n {
            lt = LogicalType::List {
                element: Box::new(lt),
            };
        }
        lt
    }
    fn map_n(n: usize) -> LogicalType {
        let mut lt = LogicalType::Utf8;
        for _ in 0..n {
            lt = LogicalType::Map {
                value: Box::new(lt),
                nullable: false,
            };
        }
        lt
    }
    fn table_n(n: usize) -> LogicalType {
        let mut lt = LogicalType::Utf8;
        for i in 0..n {
            lt = LogicalType::Table {
                fields: vec![ColumnSpec::new(format!("f{i}"), lt, true, "F.")],
            };
        }
        lt
    }

    for lt in [
        list_n(MAX_NESTING_DEPTH),
        map_n(MAX_NESTING_DEPTH),
        table_n(MAX_NESTING_DEPTH),
    ] {
        assert!(
            to_arrow_type(&lt).is_ok(),
            "depth 16 must convert: {}",
            lt.as_str()
        );
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col("c", lt, false)],
        };
        let validator = Validator::strict(&spec).expect("depth 16 spec must be valid");
        let schema = to_arrow_schema(&spec).unwrap();
        validator
            .with_stamp(schema_seal::StampPolicy::Ignore)
            .validate(&schema)
            .expect("depth 16 schema must validate");
    }
    for lt in [
        list_n(MAX_NESTING_DEPTH + 1),
        map_n(MAX_NESTING_DEPTH + 1),
        table_n(MAX_NESTING_DEPTH + 1),
    ] {
        assert!(to_arrow_type(&lt).is_err(), "depth 17 must not convert");
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col("c", lt, false)],
        };
        assert!(
            Validator::strict(&spec).is_err(),
            "depth 17 spec must be rejected"
        );
    }
}

#[test]
fn schema_validation_rejects_list_and_map_dtype_mismatches() {
    use schema_seal::arrow_schema::{DataType, Field};
    use std::sync::Arc;

    // List: wrong container, wrong element name, nullable element.
    let list = || LogicalType::List {
        element: Box::new(LogicalType::UInt64),
    };
    let err = validate_one(list(), struct_dt(vec![]), false).unwrap_err();
    assert!(err.contains("expected List"), "{err}");

    let err = validate_one(
        list(),
        DataType::List(Arc::new(Field::new("item", DataType::UInt64, false))),
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("expected list element field `element`, got `item`"),
        "{err}"
    );

    let err = validate_one(
        list(),
        DataType::List(Arc::new(Field::new("element", DataType::UInt64, true))),
        false,
    )
    .unwrap_err();
    assert!(err.contains("list element must be non-nullable"), "{err}");

    // Map: one case per structural guard, in walker order.
    let map = || LogicalType::Map {
        value: Box::new(LogicalType::UInt64),
        nullable: false,
    };
    let entries =
        |key: (&str, DataType, bool), value: (&str, DataType, bool)| struct_dt(vec![key, value]);
    let ok_entries = || {
        entries(
            ("key", DataType::Utf8, false),
            ("value", DataType::UInt64, false),
        )
    };

    let err = validate_one(map(), DataType::Utf8, false).unwrap_err();
    assert!(err.contains("expected Map"), "{err}");

    let err = validate_one(map(), map_dt("entries", true, ok_entries()), false).unwrap_err();
    assert!(
        err.contains("map entries field must be non-nullable"),
        "{err}"
    );

    let err = validate_one(map(), map_dt("entry", false, ok_entries()), false).unwrap_err();
    assert!(
        err.contains("expected map entries field `entries`, got `entry`"),
        "{err}"
    );

    let err = validate_one(map(), map_dt("entries", false, DataType::Utf8), false).unwrap_err();
    assert!(
        err.contains("expected map entries struct with 2 fields (key, value), got Utf8"),
        "{err}"
    );

    let err = validate_one(
        map(),
        map_dt(
            "entries",
            false,
            struct_dt(vec![("key", DataType::Utf8, false)]),
        ),
        false,
    )
    .unwrap_err();
    assert!(err.contains("got 1 field(s)"), "{err}");

    let err = validate_one(
        map(),
        map_dt(
            "entries",
            false,
            entries(
                ("k", DataType::Utf8, false),
                ("value", DataType::UInt64, false),
            ),
        ),
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("expected map key field `key`, got `k`"),
        "{err}"
    );

    let err = validate_one(
        map(),
        map_dt(
            "entries",
            false,
            entries(
                ("key", DataType::Utf8, true),
                ("value", DataType::UInt64, false),
            ),
        ),
        false,
    )
    .unwrap_err();
    assert!(err.contains("map key must be non-nullable"), "{err}");

    let err = validate_one(
        map(),
        map_dt(
            "entries",
            false,
            entries(
                ("key", DataType::Int64, false),
                ("value", DataType::UInt64, false),
            ),
        ),
        false,
    )
    .unwrap_err();
    assert!(err.contains("expected map key Utf8, got Int64"), "{err}");

    let err = validate_one(
        map(),
        map_dt(
            "entries",
            false,
            entries(
                ("key", DataType::Utf8, false),
                ("val", DataType::UInt64, false),
            ),
        ),
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("expected map value field `value`, got `val`"),
        "{err}"
    );

    let err = validate_one(
        map(),
        map_dt(
            "entries",
            false,
            entries(
                ("key", DataType::Utf8, false),
                ("value", DataType::UInt64, true),
            ),
        ),
        false,
    )
    .unwrap_err();
    assert!(
        err.contains("map value nullability mismatch (expected false, got true)"),
        "{err}"
    );

    // Alternate producer spellings still validate.
    let alt = map_dt(
        "key_value",
        false,
        entries(
            ("keys", DataType::Utf8, false),
            ("values", DataType::UInt64, false),
        ),
    );
    validate_one(map(), alt, false).unwrap();
}

fn col(name: &str, lt: LogicalType, nullable: bool) -> ColumnSpec {
    ColumnSpec::new(name, lt, nullable, "T.")
}

fn spec(order_significant: bool) -> TableSchema {
    TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant,
        columns: vec![
            col("a", LogicalType::Utf8, false),
            col("b", LogicalType::Int64, true),
        ],
    }
}

#[test]
fn every_metadata_map_shape_validates_a_stamped_schema() {
    use std::collections::{BTreeMap, HashMap};

    let spec = spec(true);
    // Unstamped derived schema: the stamp must come from each external
    // `MetadataMap` source below, one per impl shape.
    let schema = to_arrow_schema(&spec).unwrap();
    let validator = Validator::strict(&spec).unwrap();
    let stamp = spec.seal_metadata();

    let btree: BTreeMap<String, String> = stamp
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    validator
        .validate(&Stamped {
            inner: &schema,
            metadata: btree,
        })
        .unwrap();

    let hash: HashMap<String, String> = stamp
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    validator
        .validate(&Stamped {
            inner: &schema,
            metadata: hash,
        })
        .unwrap();

    let pairs: Vec<(String, String)> = stamp
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    validator
        .validate(&Stamped {
            inner: &schema,
            metadata: pairs.clone(),
        })
        .unwrap();
    validator
        .validate(&Stamped {
            inner: &schema,
            metadata: pairs.as_slice(),
        })
        .unwrap();

    let str_pairs: Vec<(&str, &str)> = stamp.iter().map(|(k, v)| (*k, v.as_str())).collect();
    validator
        .validate(&Stamped {
            inner: &schema,
            metadata: str_pairs.as_slice(),
        })
        .unwrap();
}

#[test]
fn to_arrow_field_preserves_name_type_and_nullability() {
    let field = to_arrow_field(&col("n", LogicalType::Int64, false)).unwrap();
    assert_eq!(field.name(), "n");
    assert_eq!(
        field.data_type(),
        &schema_seal::arrow_schema::DataType::Int64
    );
    assert!(!field.is_nullable());
}

#[test]
fn strict_unordered_rejects_duplicate_actual_field() {
    use schema_seal::arrow_schema::{DataType, Field, Schema as ArrowSchema};

    let spec = spec(false);
    // Two occurrences of `a`, none of `b`: column count matches, so the
    // strict-unordered walker reaches the duplicate guard for `a`.
    let actual = ArrowSchema::new(vec![
        Field::new("a", DataType::Utf8, false),
        Field::new("a", DataType::Utf8, false),
    ]);
    let err = Validator::strict(&spec)
        .unwrap()
        .validate(&actual)
        .unwrap_err();
    assert!(err.to_string().contains("duplicate field"), "{err}");
    assert_eq!(err.path, "a");
}

#[cfg(feature = "arrow-array")]
mod batch {
    use super::*;
    use schema_seal::{to_sealed_arrow_schema, StampPolicy};
    use std::sync::Arc;

    use arrow_array::builder::{Int32Builder, ListBuilder};
    use arrow_array::{ArrayRef, RecordBatch, StringArray};
    use arrow_schema::{DataType, Field};

    fn utf8(values: Vec<Option<&str>>) -> ArrayRef {
        Arc::new(StringArray::from(values)) as ArrayRef
    }

    fn two_col_spec(order_significant: bool) -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant,
            columns: vec![
                col("ticker", LogicalType::Utf8, false),
                col("cik", LogicalType::Utf8, true),
            ],
        }
    }

    #[test]
    fn build_rejects_missing_named_column_when_unordered() {
        let spec = two_col_spec(false);
        let schema = Arc::new(to_sealed_arrow_schema(&spec).unwrap());
        // Same count as the spec (passes the arity check) but `cik` is
        // replaced by an unknown name, so assembly cannot resolve it.
        let named = vec![
            ("ticker", utf8(vec![Some("AAPL")])),
            ("zzz", utf8(vec![Some("0000320193")])),
        ];
        let err = Validator::strict(&spec)
            .unwrap()
            .build_record_batch(schema, named)
            .unwrap_err();
        assert!(err.to_string().contains("missing column `cik`"), "{err}");
    }

    #[test]
    fn build_surfaces_try_new_length_mismatch() {
        let spec = two_col_spec(true);
        let schema = Arc::new(to_sealed_arrow_schema(&spec).unwrap());
        // Per-column type/null checks pass; only `RecordBatch::try_new`
        // can catch the row-count mismatch, surfaced under the spec id.
        let named = vec![
            ("ticker", utf8(vec![Some("AAPL"), Some("MSFT")])),
            ("cik", utf8(vec![Some("0000320193")])),
        ];
        let err = Validator::strict(&spec)
            .unwrap()
            .build_record_batch(schema, named)
            .unwrap_err();
        assert_eq!(err.path, "demo", "{err}");
        assert!(!err.message.is_empty(), "{err}");
    }

    #[test]
    fn list_null_parent_row_skips_its_elements() {
        let spec = TableSchema {
            id: "lists".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col(
                "vals",
                LogicalType::List {
                    element: Box::new(LogicalType::Int32),
                },
                true,
            )],
        };
        // Row 0 is a null list; row 1 is fully populated. Validation
        // must pass: the null parent row is skipped, not descended into.
        let mut list_builder = ListBuilder::new(Int32Builder::new()).with_field(Field::new(
            "element",
            DataType::Int32,
            false,
        ));
        list_builder.append(false);
        list_builder.values().append_value(1);
        list_builder.values().append_value(2);
        list_builder.append(true);
        let values: ArrayRef = Arc::new(list_builder.finish()) as ArrayRef;
        let schema = Arc::new(to_arrow_schema(&spec).unwrap());
        let batch = RecordBatch::try_new(schema, vec![values]).unwrap();
        let validator = Validator::strict(&spec)
            .unwrap()
            .with_stamp(StampPolicy::Ignore);
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn map_builder_batch_with_producer_names_validates() {
        use arrow_array::builder::{MapBuilder, MapFieldNames, StringBuilder, UInt64Builder};

        // A batch built with standard Arrow builders under producer
        // field names (`key_value`/`keys`/`values`) validates against
        // its own schema (the Parquet-without-embedded-schema shape).
        let spec = TableSchema {
            id: "maps".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col(
                "languages",
                LogicalType::Map {
                    value: Box::new(LogicalType::UInt64),
                    nullable: false,
                },
                true,
            )],
        };
        let mut builder = MapBuilder::new(
            Some(MapFieldNames {
                entry: "key_value".into(),
                key: "keys".into(),
                value: "values".into(),
            }),
            StringBuilder::new(),
            UInt64Builder::new(),
        )
        .with_values_field(Field::new("values", DataType::UInt64, false));
        builder.keys().append_value("Rust");
        builder.values().append_value(918234);
        builder.append(true).unwrap();
        builder.keys().append_value("Go");
        builder.values().append_value(7);
        builder.append(true).unwrap();
        let map = builder.finish();
        let schema = Arc::new(schema_seal::arrow_schema::Schema::new(vec![
            Field::new_map(
                "languages",
                "key_value",
                Field::new("keys", DataType::Utf8, false),
                Field::new("values", DataType::UInt64, false),
                false,
                true,
            ),
        ]));
        let batch = RecordBatch::try_new(schema, vec![Arc::new(map) as ArrayRef]).unwrap();
        let validator = Validator::strict(&spec)
            .unwrap()
            .with_stamp(StampPolicy::Ignore);
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn random_map_batches_validate_or_reject_never_panic() {
        // Fixed-seed fuzz over the batch walker: randomly built valid
        // `MapArray`s (incl. empty maps, null rows, and mid-array
        // slices whose offsets do not start at 0) must validate; a
        // wrong-typed array must reject cleanly. Panics are failures.
        use arrow::buffer::{NullBuffer, OffsetBuffer, ScalarBuffer};
        use arrow_array::{Array as _, MapArray, StructArray, UInt64Array};
        use rand::{rngs::StdRng, RngExt, SeedableRng};

        let spec = TableSchema {
            id: "maps".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                true,
            )],
        };
        let validator = Validator::strict(&spec)
            .unwrap()
            .with_stamp(StampPolicy::Ignore);
        let schema = Arc::new(to_arrow_schema(&spec).unwrap());
        let entries_fields = || {
            arrow_schema::Fields::from(vec![
                Field::new("key", DataType::Utf8, false),
                Field::new("value", DataType::UInt64, false),
            ])
        };

        let mut rng = StdRng::seed_from_u64(0x9A7F_00D5);
        // Monotonic counter: keys are unique within every row (the
        // validator rejects duplicate keys in a row, JSON parity).
        let mut next_key = 0u64;
        for _ in 0..200 {
            let rows = rng.random_range(0..=4usize);
            let mut offsets: Vec<i32> = vec![0];
            let mut keys: Vec<String> = Vec::new();
            let mut values: Vec<u64> = Vec::new();
            let mut validity: Vec<bool> = Vec::new();
            for _ in 0..rows {
                validity.push(rng.random_bool(0.75));
                let n = rng.random_range(0..=3usize);
                for _ in 0..n {
                    keys.push(format!("lang{next_key}"));
                    next_key += 1;
                    values.push(rng.random());
                }
                offsets.push(offsets.last().unwrap() + n as i32);
            }
            let nulls = if validity.iter().all(|v| *v) {
                None
            } else {
                Some(validity.iter().cloned().collect::<NullBuffer>())
            };
            let entries = StructArray::new(
                entries_fields(),
                vec![
                    Arc::new(StringArray::from(keys)) as ArrayRef,
                    Arc::new(UInt64Array::from(values)) as ArrayRef,
                ],
                None,
            );
            let field = Arc::new(Field::new(
                "entries",
                DataType::Struct(entries_fields()),
                false,
            ));
            let map = MapArray::new(
                field,
                OffsetBuffer::new(ScalarBuffer::from(offsets)),
                entries,
                nulls,
                false,
            );
            let batch = RecordBatch::try_new(Arc::clone(&schema), vec![Arc::new(map) as ArrayRef])
                .expect("random valid map array assembles");
            validator.validate(&batch).unwrap();

            // A mid-array slice (prefix rows dropped, so the entry
            // buffers start mid-array; a `0` slice would be a no-op
            // that never exercises slice handling) validates too.
            if rows > 1 {
                let offset = rng.random_range(1..rows);
                let sliced = batch
                    .column(0)
                    .as_any()
                    .downcast_ref::<MapArray>()
                    .unwrap()
                    .slice(offset, rows - offset);
                assert_eq!(sliced.len(), rows - offset, "slice must drop prefix rows");
                let sliced_batch =
                    RecordBatch::try_new(schema.clone(), vec![Arc::new(sliced) as ArrayRef])
                        .expect("sliced map assembles");
                validator.validate(&sliced_batch).unwrap();
            }
            // Wrong physical type rejects cleanly (or fails assembly):
            // either outcome is fine, a panic is not.
            let wrong: ArrayRef = Arc::new(StringArray::from(vec!["x"; rows])) as ArrayRef;
            if let Ok(batch) = RecordBatch::try_new(schema.clone(), vec![wrong]) {
                assert!(validator.validate(&batch).is_err());
            }
        }
    }
}
