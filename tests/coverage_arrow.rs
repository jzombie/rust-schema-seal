//! Edge-branch coverage for the Arrow surface: every `MetadataMap`
//! source shape, the `to_arrow_field` default converter, the
//! strict-unordered duplicate-field guard, and the
//! `build_record_batch` assembly failures that schema validation
//! cannot reach. Gated on the `arrow` feature like the code it covers.

#![cfg(feature = "arrow")]

use schema_seal::{
    to_arrow_field, to_arrow_schema, ColumnSpec, LogicalType, Stamped, TableSchema, Validate,
    Validator,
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
                let _ = validator
                    .with_stamp(schema_seal::StampPolicy::Ignore)
                    .validate(&arrow_schema);
            }
        }
    }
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
