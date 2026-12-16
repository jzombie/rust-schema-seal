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
}
