//! Optional `RecordBatch` validation/construction (`arrow-array` feature):
//! the write-time counterpart to the `arrow` schema converters, so Parquet/
//! Arrow producers don't each reimplement named-column assembly and
//! per-batch enforcement against their [`TableSchema`].
//!
//! [`validate_record_batch`] enforces the spec against an assembled batch
//! (schema via [`crate::validate_arrow_schema`], plus actual null counts
//! for non-nullable columns). [`build_record_batch`] enforces the spec on
//! named `(column, array)` pairs _before_ assembly, so a positional swap
//! of same-type columns fails instead of shipping. Types use the default
//! mapping (`Custom` defaults to `Utf8`, as in [`crate::to_arrow_type`]).

use std::sync::Arc;

use arrow_array::{ArrayRef, RecordBatch};
use arrow_schema::Schema as ArrowSchema;

use crate::arrow_mapping::validate_arrow_schema_with_fingerprint;
use crate::validate::ValidationFailure;
use crate::{to_arrow_type, ColumnSpec, TableSchema};

fn validation_failure(path: impl Into<String>, message: impl Into<String>) -> ValidationFailure {
    ValidationFailure {
        path: path.into(),
        message: message.into(),
    }
}

/// Per-array contract: exact `DataType` for the column's logical type, and
/// no nulls in a non-nullable column.
fn check_array(column: &ColumnSpec, array: &ArrayRef) -> Result<(), ValidationFailure> {
    let expected = to_arrow_type(&column.logical_type)
        .map_err(|e| validation_failure(column.name.clone(), e.to_string()))?;
    if array.data_type() != &expected {
        return Err(validation_failure(
            column.name.clone(),
            format!(
                "column `{}` expected {expected:?}, got {:?}",
                column.name,
                array.data_type()
            ),
        ));
    }
    if !column.nullable && array.null_count() > 0 {
        return Err(validation_failure(
            column.name.clone(),
            format!(
                "non-nullable column `{}` contains {} null(s)",
                column.name,
                array.null_count()
            ),
        ));
    }
    Ok(())
}

/// Enforce `spec` against an assembled batch: its schema via
/// [`crate::validate_arrow_schema`], plus actual null counts for
/// non-nullable columns. Re-fingerprints `spec` per call: per-batch
/// callers should cache the digest and use
/// [`validate_record_batch_with_fingerprint`].
pub fn validate_record_batch(
    spec: &TableSchema,
    batch: &RecordBatch,
) -> Result<(), ValidationFailure> {
    validate_record_batch_with_fingerprint(spec, &spec.fingerprint_hex(), batch)
}

/// [`validate_record_batch`] with a caller-cached `fingerprint_hex` (the
/// caller guarantees it equals `spec.fingerprint_hex()`), so hot paths
/// hashing once at startup pay no per-call SHA-256.
pub fn validate_record_batch_with_fingerprint(
    spec: &TableSchema,
    fingerprint_hex: &str,
    batch: &RecordBatch,
) -> Result<(), ValidationFailure> {
    let actual = batch.schema();
    validate_arrow_schema_with_fingerprint(spec, fingerprint_hex, actual.as_ref())?;
    // Schema validation passed, so every spec column resolves to exactly
    // one batch column (positionally, or by name when unordered).
    for (i, column) in spec.columns.iter().enumerate() {
        if column.nullable {
            continue;
        }
        let idx = if spec.order_significant {
            i
        } else {
            actual
                .index_of(&column.name)
                .expect("schema validation matched every column by name")
        };
        let nulls = batch.column(idx).null_count();
        if nulls > 0 {
            return Err(validation_failure(
                column.name.clone(),
                format!(
                    "non-nullable column `{}` contains {nulls} null(s)",
                    column.name
                ),
            ));
        }
    }
    Ok(())
}

/// Assemble a [`RecordBatch`] from named `(column, array)` pairs, enforcing
/// `spec` before assembly: `arrow_schema` validated against `spec`, then
/// column count, names, exact `DataType`s, and non-nullability (null
/// counts).
///
/// Positional name matching when `order_significant` is true (a transposed
/// pair fails even though `RecordBatch::try_new` alone would accept
/// same-type arrays); name lookup when false, assembling arrays in
/// `arrow_schema.fields()` order so `arrays[i]` always binds to
/// `arrow_schema.field(i)` (a valid unordered permutation's same-type
/// columns are never transposed). Re-fingerprints `spec` per call:
/// throughput-sensitive callers should cache the digest and use
/// [`build_record_batch_with_fingerprint`]. `arrow_schema` should be the
/// sealed schema from [`crate::to_sealed_arrow_schema`];
/// `RecordBatch::try_new` still checks array lengths against it.
pub fn build_record_batch(
    spec: &TableSchema,
    arrow_schema: Arc<ArrowSchema>,
    named_columns: Vec<(&str, ArrayRef)>,
) -> Result<RecordBatch, ValidationFailure> {
    build_record_batch_with_fingerprint(spec, &spec.fingerprint_hex(), arrow_schema, named_columns)
}

/// [`build_record_batch`] with a caller-cached `fingerprint_hex` (the
/// caller guarantees it equals `spec.fingerprint_hex()`), so hot paths
/// hashing once at startup pay no per-call SHA-256.
pub fn build_record_batch_with_fingerprint(
    spec: &TableSchema,
    fingerprint_hex: &str,
    arrow_schema: Arc<ArrowSchema>,
    named_columns: Vec<(&str, ArrayRef)>,
) -> Result<RecordBatch, ValidationFailure> {
    // Validate the supplied schema first: an unsealed, mismatched, or
    // nullability-relaxed `arrow_schema` must never produce a batch that
    // then fails `validate_record_batch`. This also rejects duplicate
    // column names in `spec` (see `validate_arrow_schema_with_fingerprint`).
    validate_arrow_schema_with_fingerprint(spec, fingerprint_hex, arrow_schema.as_ref())?;
    if named_columns.len() != spec.columns.len() {
        return Err(validation_failure(
            spec.id.clone(),
            format!(
                "expected {} columns, got {}",
                spec.columns.len(),
                named_columns.len()
            ),
        ));
    }
    {
        use std::collections::HashSet;
        let mut seen = HashSet::with_capacity(named_columns.len());
        for (name, _) in &named_columns {
            if !seen.insert(*name) {
                return Err(validation_failure(
                    (*name).to_string(),
                    format!("duplicate column `{name}` in named columns"),
                ));
            }
        }
    }

    let mut arrays: Vec<ArrayRef> = Vec::with_capacity(spec.columns.len());
    if spec.order_significant {
        for (idx, ((name, array), column)) in
            named_columns.into_iter().zip(&spec.columns).enumerate()
        {
            if name != column.name {
                return Err(validation_failure(
                    column.name.clone(),
                    format!("column {idx} expected `{}`, got `{name}`", column.name),
                ));
            }
            check_array(column, &array)?;
            arrays.push(array);
        }
    } else {
        // Assemble in `arrow_schema.fields()` order, not spec order:
        // for an unordered spec the supplied schema may be any valid
        // permutation, and `RecordBatch::try_new` checks `DataType`
        // only, so spec-order arrays would silently transpose
        // same-type columns against the permuted fields.
        for field in arrow_schema.fields() {
            let column = spec
                .columns
                .iter()
                .find(|c| &c.name == field.name())
                .ok_or_else(|| {
                    validation_failure(
                        field.name().clone(),
                        format!("missing column `{}` in spec", field.name()),
                    )
                })?;
            let array = named_columns
                .iter()
                .find(|(name, _)| *name == field.name())
                .map(|(_, array)| array)
                .ok_or_else(|| {
                    validation_failure(
                        field.name().clone(),
                        format!("missing column `{}`", field.name()),
                    )
                })?;
            check_array(column, array)?;
            arrays.push(Arc::clone(array));
        }
    }

    RecordBatch::try_new(arrow_schema, arrays)
        .map_err(|e| validation_failure(spec.id.clone(), e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arrow_mapping::to_sealed_arrow_schema;
    use crate::LogicalType;
    use arrow_array::{BooleanArray, StringArray};
    use arrow_schema::{DataType, Field};

    fn spec(order_significant: bool) -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant,
            columns: vec![
                ColumnSpec::new("ticker", LogicalType::Utf8, false, "T."),
                ColumnSpec::new("cik", LogicalType::Utf8, true, "C."),
                ColumnSpec::new("adequate", LogicalType::Boolean, false, "A."),
            ],
        }
    }

    fn sealed(spec: &TableSchema) -> Arc<ArrowSchema> {
        Arc::new(to_sealed_arrow_schema(spec).unwrap())
    }

    fn utf8(values: Vec<Option<&str>>) -> ArrayRef {
        Arc::new(StringArray::from(values)) as ArrayRef
    }

    fn valid_columns() -> Vec<(&'static str, ArrayRef)> {
        vec![
            ("ticker", utf8(vec![Some("AAPL")])),
            ("cik", utf8(vec![Some("0000320193")])),
            (
                "adequate",
                Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
            ),
        ]
    }

    #[test]
    fn build_and_validate_happy_path() {
        let spec = spec(true);
        let batch = build_record_batch(&spec, sealed(&spec), valid_columns()).unwrap();
        assert_eq!(batch.num_rows(), 1);
        validate_record_batch(&spec, &batch).unwrap();
        let fp = spec.fingerprint_hex();
        validate_record_batch_with_fingerprint(&spec, &fp, &batch).unwrap();
        let err = validate_record_batch_with_fingerprint(&spec, "00", &batch).unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
    }

    #[test]
    fn build_rejects_swaps_wrong_types_nulls_and_short_input() {
        let spec = spec(true);
        let schema = sealed(&spec);

        let mut swapped = valid_columns();
        swapped.swap(0, 1);
        let err = build_record_batch(&spec, Arc::clone(&schema), swapped).unwrap_err();
        assert!(
            err.to_string()
                .contains("column 0 expected `ticker`, got `cik`"),
            "{err}"
        );

        let mut wrong_type = valid_columns();
        wrong_type[1].1 = Arc::new(BooleanArray::from(vec![true])) as ArrayRef;
        let err = build_record_batch(&spec, Arc::clone(&schema), wrong_type).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `cik` expected Utf8, got Boolean"),
            "{err}"
        );

        let mut nulled = valid_columns();
        nulled[0].1 = utf8(vec![None]);
        let err = build_record_batch(&spec, Arc::clone(&schema), nulled).unwrap_err();
        assert!(
            err.to_string()
                .contains("non-nullable column `ticker` contains 1 null(s)"),
            "{err}"
        );

        let mut short = valid_columns();
        short.pop();
        let err = build_record_batch(&spec, schema, short).unwrap_err();
        assert!(
            err.to_string().contains("expected 3 columns, got 2"),
            "{err}"
        );
    }

    #[test]
    fn build_unordered_assembles_in_spec_order() {
        let spec = spec(false);
        let mut cols = valid_columns();
        cols.reverse();
        let batch = build_record_batch(&spec, sealed(&spec), cols).unwrap();
        let schema = batch.schema();
        let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(names, vec!["ticker", "cik", "adequate"]);
        validate_record_batch(&spec, &batch).unwrap();
    }

    #[test]
    fn build_unordered_binds_arrays_in_arrow_schema_order() {
        // A valid unordered permutation ([cik, ticker, adequate]) must
        // bind each named array to its field: assembling in spec order
        // would silently transpose the same-type ticker/cik values.
        let spec = spec(false);
        let sealed_schema = sealed(&spec);
        let mut fields: Vec<Field> = sealed_schema
            .fields()
            .iter()
            .map(|f| (**f).clone())
            .collect();
        fields.swap(0, 1);
        let permuted = Arc::new(ArrowSchema::new_with_metadata(
            fields,
            sealed_schema.metadata().clone(),
        ));
        let batch = build_record_batch(&spec, permuted, valid_columns()).unwrap();
        let schema = batch.schema();
        let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
        assert_eq!(names, vec!["cik", "ticker", "adequate"]);
        let cik_idx = schema.index_of("cik").unwrap();
        let ticker_idx = schema.index_of("ticker").unwrap();
        let cik = batch
            .column(cik_idx)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        let ticker = batch
            .column(ticker_idx)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap();
        assert_eq!(cik.value(0), "0000320193");
        assert_eq!(ticker.value(0), "AAPL");
        validate_record_batch(&spec, &batch).unwrap();
    }

    #[test]
    fn build_rejects_unsealed_and_nullability_mismatched_schema() {
        let spec = spec(true);

        // Unsealed (unstamped) schema: must fail in build, not only in
        // a later validate_record_batch call.
        let bare = Arc::new(ArrowSchema::new(vec![
            Field::new("ticker", DataType::Utf8, false),
            Field::new("cik", DataType::Utf8, true),
            Field::new("adequate", DataType::Boolean, false),
        ]));
        let err = build_record_batch(&spec, bare, valid_columns()).unwrap_err();
        assert!(err.to_string().contains("schema_seal.id"), "{err}");

        // Nullability relaxed on a non-nullable spec column.
        let sealed_schema = sealed(&spec);
        let mut fields: Vec<Field> = sealed_schema
            .fields()
            .iter()
            .map(|f| (**f).clone())
            .collect();
        let f = &fields[0];
        fields[0] =
            Field::new(f.name(), f.data_type().clone(), true).with_metadata(f.metadata().clone());
        let relaxed = Arc::new(ArrowSchema::new_with_metadata(
            fields,
            sealed_schema.metadata().clone(),
        ));
        let err = build_record_batch(&spec, relaxed, valid_columns()).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `ticker` nullability mismatch"),
            "{err}"
        );
    }

    #[test]
    fn build_rejects_duplicate_named_columns_and_bad_fingerprint() {
        let unordered = spec(false);
        let mut cols = valid_columns();
        cols[1].0 = "ticker";
        let err = build_record_batch(&unordered, sealed(&unordered), cols).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");

        let ordered = spec(true);
        let fp = ordered.fingerprint_hex();
        let batch =
            build_record_batch_with_fingerprint(&ordered, &fp, sealed(&ordered), valid_columns())
                .unwrap();
        validate_record_batch(&ordered, &batch).unwrap();
        let err =
            build_record_batch_with_fingerprint(&ordered, "00", sealed(&ordered), valid_columns())
                .unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
    }

    #[test]
    fn validate_rejects_nulls_in_non_nullable_and_unsealed_batches() {
        let spec = spec(true);

        // Nulls present despite a correct (non-nullable) field declaration.
        let batch = build_record_batch(
            &spec,
            sealed(&spec),
            vec![
                ("ticker", utf8(vec![None])),
                ("cik", utf8(vec![Some("0000320193")])),
                (
                    "adequate",
                    Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
                ),
            ],
        );
        assert!(batch.is_err(), "build must reject nulls in ticker");

        // Hand-assembled batch against an unstamped schema: schema
        // validation rejects it on the seal, before any null check.
        let bare = Arc::new(ArrowSchema::new(vec![
            Field::new("ticker", DataType::Utf8, false),
            Field::new("cik", DataType::Utf8, true),
            Field::new("adequate", DataType::Boolean, false),
        ]));
        let batch = RecordBatch::try_new(
            bare,
            vec![
                utf8(vec![Some("AAPL")]),
                utf8(vec![Some("0000320193")]),
                Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
            ],
        )
        .unwrap();
        let err = validate_record_batch(&spec, &batch).unwrap_err();
        assert!(err.to_string().contains("schema_seal.id"), "{err}");

        // Null in a non-nullable column under a sealed schema.
        // `RecordBatch::try_new` rejects this itself (arrow 60 checks
        // field nullability), so construct unchecked (equal column
        // lengths) to exercise the validator's own null-count check,
        // which covers batches from readers/other constructors too.
        let sealed_schema = sealed(&spec);
        // SAFETY: schema fields match column types/order and all three
        // columns have length 1 (row_count).
        let batch = unsafe {
            RecordBatch::new_unchecked(
                Arc::clone(&sealed_schema),
                vec![
                    utf8(vec![None]),
                    utf8(vec![Some("0000320193")]),
                    Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
                ],
                1,
            )
        };
        let err = validate_record_batch(&spec, &batch).unwrap_err();
        assert!(
            err.to_string()
                .contains("non-nullable column `ticker` contains 1 null(s)"),
            "{err}"
        );
    }
}
