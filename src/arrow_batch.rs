//! Optional `RecordBatch` validation/construction (`arrow-array` feature):
//! the write-time counterpart to the `arrow` schema converters, so Parquet/
//! Arrow producers don't each reimplement named-column assembly and
//! per-batch enforcement against their [`TableSchema`](crate::TableSchema).
//!
//! Enforcement is the unified [`crate::Validator`] through
//! `Validate<RecordBatch>` (schema contract plus recursive null checks:
//! non-nullable `Table` fields inside valid structs, null elements
//! inside valid lists, and null entries/keys, required null values,
//! plus duplicate keys inside valid maps, mirroring JSON validation) and
//! [`Validator::build_record_batch`], which enforces the spec on named
//! `(column, array)` pairs _before_ assembly, so a positional swap of
//! same-type columns fails instead of shipping. The validator's cached
//! fingerprint, stamp policy, mode (strict for building), and
//! custom-type mapper apply throughout, so no separate
//! `*_with_fingerprint` parameters.

use std::collections::HashSet;
use std::sync::Arc;

use arrow_array::{
    Array, ArrayRef, LargeStringArray, ListArray, MapArray, RecordBatch, StringArray, StructArray,
};
use arrow_schema::Schema as ArrowSchema;

use crate::arrow_mapping::{validate_arrow_schema_inner, CustomTypeMapper, MetadataMap, Stamped};
use crate::validate::{Validate, ValidationFailure, ValidationMode, Validator};
use crate::{to_arrow_type_with_custom, ColumnSpec, LogicalType, MAX_NESTING_DEPTH};

fn validation_failure(path: impl Into<String>, message: impl Into<String>) -> ValidationFailure {
    ValidationFailure {
        path: path.into(),
        message: message.into(),
    }
}

/// Per-array contract: exact `DataType` for the column's logical type
/// (under `mapper`), and no nulls where the spec forbids them, checked
/// recursively, mirroring JSON validation: a null inside a struct row
/// that is itself null is ignored, a null in a non-nullable nested
/// `Table` field of a valid struct fails, a null element inside a
/// valid list row fails, and a null entry or key, a null value in a
/// required-value map, or a duplicate key inside a valid map row
/// fails (list element nullability is not modeled; JSON objects have
/// unique keys, so Arrow rows must too).
fn check_array<M: CustomTypeMapper>(
    column: &ColumnSpec,
    array: &ArrayRef,
    mapper: &M,
) -> Result<(), ValidationFailure> {
    let expected = to_arrow_type_with_custom(&column.logical_type, |name, params| {
        mapper.map_custom(name, params)
    })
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
    check_column_values(column, array, None, 0, &column.name)
}

fn row_is_null(array: &ArrayRef, i: usize) -> bool {
    array.is_null(i)
}

/// Row-wise AND of the parent validity (rows already known valid) with
/// this array's own validity bitmap.
fn combined_validity(parent: Option<&[bool]>, array: &ArrayRef) -> Vec<bool> {
    (0..array.len())
        .map(|i| parent.is_none_or(|p| p[i]) && !row_is_null(array, i))
        .collect()
}

fn check_column_values(
    column: &ColumnSpec,
    array: &ArrayRef,
    parent_valid: Option<&[bool]>,
    depth: usize,
    path: &str,
) -> Result<(), ValidationFailure> {
    if !column.nullable {
        let nulls = (0..array.len())
            .filter(|&i| parent_valid.is_none_or(|p| p[i]) && row_is_null(array, i))
            .count();
        if nulls > 0 {
            return Err(validation_failure(
                path,
                format!(
                    "non-nullable column `{}` contains {nulls} null(s)",
                    column.name
                ),
            ));
        }
    }
    check_values(&column.logical_type, array, parent_valid, depth, path)
}

fn check_values(
    logical_type: &LogicalType,
    array: &ArrayRef,
    parent_valid: Option<&[bool]>,
    depth: usize,
    path: &str,
) -> Result<(), ValidationFailure> {
    if depth > MAX_NESTING_DEPTH {
        return Err(validation_failure(
            path,
            format!("nesting depth {depth} exceeds max {MAX_NESTING_DEPTH}"),
        ));
    }
    match logical_type {
        LogicalType::Table { fields } => {
            let arr = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| validation_failure(path, "expected struct array"))?;
            let own_valid = combined_validity(parent_valid, array);
            for (field, child) in fields.iter().zip(arr.columns()) {
                check_column_values(
                    field,
                    child,
                    Some(&own_valid),
                    depth + 1,
                    &format!("{path}.{}", field.name),
                )?;
            }
            Ok(())
        }
        LogicalType::List { element } => {
            let arr = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| validation_failure(path, "expected list array"))?;
            let own_valid = combined_validity(parent_valid, array);
            let values = arr.values();
            let offsets = arr.value_offsets();
            let mut expanded = vec![false; values.len()];
            for row in 0..arr.len() {
                if !own_valid[row] {
                    continue;
                }
                let start = offsets[row] as usize;
                let end = offsets[row + 1] as usize;
                for (offset, slot) in expanded[start..end].iter_mut().enumerate() {
                    let idx = start + offset;
                    *slot = true;
                    if row_is_null(values, idx) {
                        return Err(validation_failure(
                            format!("{path}[{row}]"),
                            "null list element",
                        ));
                    }
                }
            }
            check_values(element, values, Some(&expanded), depth + 1, path)
        }
        LogicalType::Map { value, nullable } => {
            let arr = array
                .as_any()
                .downcast_ref::<MapArray>()
                .ok_or_else(|| validation_failure(path, "expected map array"))?;
            let own_valid = combined_validity(parent_valid, array);
            // The entries struct carries its own null bitmap: a null
            // entry can hide behind non-null key/value buffers (e.g.
            // from a file reader bypassing checked constructors), so
            // it is checked before either child.
            let entries = arr.entries();
            let keys = arr.keys();
            let values = arr.values();
            let offsets = arr.value_offsets();
            // Duplicate-key rejection runs over the string buffers
            // (the only key types the mapping produces; both widths
            // are accepted here for directly-driven hostile arrays).
            let string_keys = keys.as_any().downcast_ref::<StringArray>();
            let large_keys = keys.as_any().downcast_ref::<LargeStringArray>();
            let mut expanded = vec![false; values.len()];
            for row in 0..arr.len() {
                if !own_valid[row] {
                    continue;
                }
                let start = offsets[row] as usize;
                let end = offsets[row + 1] as usize;
                let mut seen: HashSet<&str> = HashSet::new();
                for (offset, slot) in expanded[start..end].iter_mut().enumerate() {
                    let idx = start + offset;
                    if entries.is_null(idx) {
                        return Err(validation_failure(
                            format!("{path}[{row}]"),
                            "null map entry",
                        ));
                    }
                    if row_is_null(keys, idx) {
                        return Err(validation_failure(format!("{path}[{row}]"), "null map key"));
                    }
                    if row_is_null(values, idx) {
                        if !*nullable {
                            return Err(validation_failure(
                                format!("{path}[{row}]"),
                                "null map value",
                            ));
                        }
                        // Optional value absent: leave the slot
                        // invalid so recursion into a container value
                        // skips it (like a null map/struct row).
                    } else {
                        *slot = true;
                    }
                    // JSON objects have unique keys, and a map row
                    // must round-trip to one: reject a repeat within
                    // this row (the same key in another row is fine).
                    let key = string_keys
                        .map(|a| a.value(idx))
                        .or_else(|| large_keys.map(|a| a.value(idx)));
                    if let Some(key) = key {
                        if !seen.insert(key) {
                            return Err(validation_failure(
                                format!("{path}[{row}]"),
                                format!("duplicate map key `{key}`"),
                            ));
                        }
                    }
                }
            }
            check_values(value, values, Some(&expanded), depth + 1, path)
        }
        _ => Ok(()),
    }
}

fn validate_batch_with<'a, M: CustomTypeMapper>(
    validator: &Validator<'a, M>,
    batch: &RecordBatch,
    stamp_lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<(), ValidationFailure> {
    let schema = batch.schema();
    validate_arrow_schema_inner(
        validator.spec(),
        validator.fingerprint_hex(),
        validator.mode(),
        validator.stamp_policy(),
        schema.as_ref(),
        stamp_lookup,
        validator.mapper(),
    )?;
    // Schema validation passed, so every present spec column resolves
    // (positionally, or by name when unordered / open). Top-level and
    // recursive null checks run over the values actually present.
    for column in validator.spec().columns.iter() {
        if let Ok(idx) = schema.index_of(&column.name) {
            check_column_values(column, batch.column(idx), None, 0, &column.name)?;
        }
    }
    Ok(())
}

impl<M: CustomTypeMapper> Validate<RecordBatch> for Validator<'_, M> {
    fn validate(&self, target: &RecordBatch) -> Result<(), ValidationFailure> {
        let schema = target.schema();
        let lookup = |key: &str| schema.metadata().get(key).cloned();
        validate_batch_with(self, target, &lookup)
    }
}

impl<M: CustomTypeMapper, S: MetadataMap> Validate<Stamped<'_, RecordBatch, S>>
    for Validator<'_, M>
{
    fn validate(&self, target: &Stamped<'_, RecordBatch, S>) -> Result<(), ValidationFailure> {
        let schema = target.inner.schema();
        let lookup = |key: &str| {
            target
                .metadata
                .get_meta(key)
                .map(str::to_owned)
                .or_else(|| schema.metadata().get(key).cloned())
        };
        validate_batch_with(self, target.inner, &lookup)
    }
}

impl<'a, M: CustomTypeMapper> Validator<'a, M> {
    /// Assemble a [`RecordBatch`] from named `(column, array)` pairs,
    /// enforcing `spec` before assembly: `arrow_schema` is validated
    /// closed-world (strict column set/order, this validator's stamp
    /// policy, and its custom mapper; the cached fingerprint makes the
    /// stamp check exact), then each named array is type- and
    /// null-checked recursively. `arrow_schema` should be the sealed
    /// schema from [`crate::to_sealed_arrow_schema`] (with the same
    /// mapper, if any); assembly binds arrays in `arrow_schema` field
    /// order so unordered specs never transpose same-type columns.
    /// `RecordBatch::try_new` still checks array lengths.
    pub fn build_record_batch(
        &self,
        arrow_schema: Arc<ArrowSchema>,
        named_columns: Vec<(&str, ArrayRef)>,
    ) -> Result<RecordBatch, ValidationFailure> {
        let lookup = |key: &str| arrow_schema.metadata().get(key).cloned();
        validate_arrow_schema_inner(
            self.spec(),
            self.fingerprint_hex(),
            ValidationMode::Strict,
            self.stamp_policy(),
            arrow_schema.as_ref(),
            &lookup,
            self.mapper(),
        )?;
        let spec = self.spec();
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
                check_array(column, &array, self.mapper())?;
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
                check_array(column, array, self.mapper())?;
                arrays.push(Arc::clone(array));
            }
        }

        RecordBatch::try_new(arrow_schema, arrays)
            .map_err(|e| validation_failure(spec.id.clone(), e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arrow_mapping::to_sealed_arrow_schema;
    use crate::{LogicalType, TableSchema};
    use arrow_array::{BooleanArray, StringArray};
    use arrow_schema::{DataType, Field};

    fn build_record_batch(
        spec: &TableSchema,
        arrow_schema: Arc<ArrowSchema>,
        cols: Vec<(&'static str, ArrayRef)>,
    ) -> Result<RecordBatch, ValidationFailure> {
        crate::Validator::strict(spec)
            .expect("valid spec")
            .build_record_batch(arrow_schema, cols)
    }

    fn validate_record_batch(
        spec: &TableSchema,
        batch: &RecordBatch,
    ) -> Result<(), ValidationFailure> {
        crate::Validator::strict(spec)
            .expect("valid spec")
            .validate(batch)
    }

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

    /// Build a `MapArray` over `values` via unchecked constructors.
    ///
    /// Callers must guarantee `offsets` is monotone and ends at
    /// `values.len()` (== `keys.len()`); `nulls` (map-row validity)
    /// and `entries_validity` (entries-struct validity) must align
    /// with `offsets.len() - 1` rows / `values.len()` entries. The
    /// unchecked constructors are required because checked ones
    /// reject the null entries/keys/values under test (as read from
    /// a file), exactly like the list case in
    /// `nested_nulls_recurse_into_struct_and_list`.
    fn make_map_array(
        offsets: Vec<i32>,
        keys: Vec<Option<&str>>,
        values: ArrayRef,
        nulls: Option<Vec<bool>>,
        entries_validity: Option<Vec<bool>>,
    ) -> ArrayRef {
        make_map_array_nullable(offsets, keys, values, nulls, entries_validity, false)
    }

    fn make_map_array_nullable(
        offsets: Vec<i32>,
        keys: Vec<Option<&str>>,
        values: ArrayRef,
        nulls: Option<Vec<bool>>,
        entries_validity: Option<Vec<bool>>,
        value_nullable: bool,
    ) -> ArrayRef {
        let entries_fields = arrow_schema::Fields::from(vec![
            Field::new("key", DataType::Utf8, false),
            Field::new("value", values.data_type().clone(), value_nullable),
        ]);
        let entries = unsafe {
            StructArray::new_unchecked(
                entries_fields.clone(),
                vec![Arc::new(StringArray::from(keys)) as ArrayRef, values],
                entries_validity.map(|n| n.into_iter().collect::<arrow::buffer::NullBuffer>()),
            )
        };
        Arc::new(unsafe {
            MapArray::new_unchecked(
                Arc::new(Field::new(
                    "entries",
                    DataType::Struct(entries_fields),
                    false,
                )),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(offsets)),
                entries,
                nulls.map(|n| n.into_iter().collect::<arrow::buffer::NullBuffer>()),
                false,
            )
        }) as ArrayRef
    }

    fn map_spec(value: LogicalType) -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(value),
                },
                true,
                "L.",
            )],
        }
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
        let stamped = crate::Stamped {
            inner: &batch,
            metadata: [("schema_seal.fingerprint", Some("00"))].as_slice(),
        };
        let err = crate::Validator::strict(&spec)
            .unwrap()
            .validate(&stamped)
            .unwrap_err();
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
        let batch = build_record_batch(&ordered, sealed(&ordered), valid_columns()).unwrap();
        validate_record_batch(&ordered, &batch).unwrap();
        let sealed_schema = sealed(&ordered);
        let mut meta = sealed_schema.metadata().clone();
        meta.insert(
            crate::META_SCHEMA_SEAL_FINGERPRINT.to_string(),
            "00".to_string(),
        );
        let tampered = Arc::new(ArrowSchema::new_with_metadata(
            sealed_schema.fields().clone(),
            meta,
        ));
        let err = build_record_batch(&ordered, tampered, valid_columns()).unwrap_err();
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

    #[test]
    fn open_batch_rejects_duplicate_actual_columns() {
        let spec = spec(true);
        let open = crate::Validator::open(&spec).unwrap();
        let sealed_schema = sealed(&spec);
        let mut fields: Vec<Field> = sealed_schema
            .fields()
            .iter()
            .map(|f| (**f).clone())
            .collect();
        fields.push(Field::new("ticker", DataType::Int64, false));
        let dup_schema = Arc::new(ArrowSchema::new_with_metadata(
            fields,
            sealed_schema.metadata().clone(),
        ));
        let batch = RecordBatch::try_new(
            dup_schema,
            vec![
                utf8(vec![Some("AAPL")]),
                utf8(vec![Some("0000320193")]),
                Arc::new(BooleanArray::from(vec![true])) as ArrayRef,
                Arc::new(arrow_array::Int64Array::from(vec![7])) as ArrayRef,
            ],
        )
        .unwrap();
        let err = open.validate(&batch).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(err.to_string().contains("ticker"), "{err}");
    }

    #[test]
    fn nested_nulls_recurse_into_struct_and_list() {
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                ColumnSpec::new(
                    "address",
                    LogicalType::Table {
                        fields: vec![
                            ColumnSpec::new("street", LogicalType::Utf8, true, "S."),
                            ColumnSpec::new("zip", LogicalType::Utf8, false, "Z."),
                        ],
                    },
                    true,
                    "A.",
                ),
                ColumnSpec::new(
                    "tags",
                    LogicalType::List {
                        element: Box::new(LogicalType::Utf8),
                    },
                    true,
                    "T.",
                ),
            ],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        let addr_fields = || {
            arrow_schema::Fields::from(vec![
                Field::new("street", DataType::Utf8, true),
                Field::new("zip", DataType::Utf8, false),
            ])
        };
        let list_field = || Arc::new(Field::new("element", DataType::Utf8, false));
        let tags_ok = || {
            Arc::new(ListArray::new(
                list_field(),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![0, 1])),
                Arc::new(StringArray::from(vec!["x"])) as ArrayRef,
                None,
            )) as ArrayRef
        };

        // Valid struct row with a null in the non-nullable `zip` fails.
        // SAFETY: fields match the columns and all lengths are 1; the
        // unchecked constructor is required because `StructArray::new`
        // itself rejects unmasked nulls in non-nullable fields, which
        // is exactly the invalid data under test (as read from a file).
        let addr_bad = Arc::new(unsafe {
            StructArray::new_unchecked(
                addr_fields(),
                vec![
                    Arc::new(StringArray::from(vec![Some("Main")])) as ArrayRef,
                    Arc::new(StringArray::from(vec![None::<&str>])) as ArrayRef,
                ],
                None,
            )
        }) as ArrayRef;
        let err = validator
            .build_record_batch(
                Arc::clone(&sealed_schema),
                vec![("address", addr_bad), ("tags", tags_ok())],
            )
            .unwrap_err();
        assert!(err.to_string().contains("zip"), "{err}");

        // Null struct row: nested nulls are ignored, like JSON.
        let addr_null = Arc::new(StructArray::new(
            addr_fields(),
            vec![
                Arc::new(StringArray::from(vec![None::<&str>])) as ArrayRef,
                Arc::new(StringArray::from(vec![None::<&str>])) as ArrayRef,
            ],
            Some([false].into_iter().collect()),
        )) as ArrayRef;
        let batch = validator
            .build_record_batch(
                Arc::clone(&sealed_schema),
                vec![("address", addr_null), ("tags", tags_ok())],
            )
            .unwrap();
        validator.validate(&batch).unwrap();

        // Null element inside a valid list row fails (JSON parity).
        // SAFETY: offsets are monotone and in bounds for the 2 values;
        // unchecked because `ListArray::new` rejects the null element
        // under test (as read from a file).
        let tags_bad = Arc::new(unsafe {
            ListArray::new_unchecked(
                list_field(),
                arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![0, 2])),
                Arc::new(StringArray::from(vec![Some("x"), None])) as ArrayRef,
                None,
            )
        }) as ArrayRef;
        let addr_ok = Arc::new(StructArray::new(
            addr_fields(),
            vec![
                Arc::new(StringArray::from(vec![Some("Main")])) as ArrayRef,
                Arc::new(StringArray::from(vec!["12345"])) as ArrayRef,
            ],
            None,
        )) as ArrayRef;
        let err = validator
            .build_record_batch(
                sealed_schema,
                vec![("address", addr_ok), ("tags", tags_bad)],
            )
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");
    }

    #[test]
    fn map_values_recurse_and_reject_null_keys_and_values() {
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    nullable: false,
                    value: Box::new(LogicalType::UInt64),
                },
                true,
                "L.",
            )],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        // Valid rows: a two-entry map and an empty map. Arrays are
        // built with the shared `make_map_array` helper (unchecked
        // constructors, as read from a file).
        let ok = make_map_array(
            vec![0, 2, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(918234), Some(7)])) as ArrayRef,
            None,
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", ok)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // Null value inside a valid row fails (JSON parity).
        let bad_value = make_map_array(
            vec![0, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None])) as ArrayRef,
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad_value)])
            .unwrap_err();
        assert!(err.to_string().contains("null map value"), "{err}");

        // Null key inside a valid row fails.
        let bad_key = make_map_array(
            vec![0, 1],
            vec![None],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1)])) as ArrayRef,
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad_key)])
            .unwrap_err();
        assert!(err.to_string().contains("null map key"), "{err}");

        // Entries under a null map row are ignored, like JSON: the null
        // value in the second row must not fail.
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None])) as ArrayRef,
            Some(vec![true, false]),
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // Null entries-struct row inside a valid map row fails, even
        // though the key/value buffers are non-null (SEV-1).
        let bad_entry = make_map_array(
            vec![0, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            None,
            Some(vec![true, false]),
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad_entry)])
            .unwrap_err();
        assert!(err.to_string().contains("null map entry"), "{err}");
        assert_eq!(err.path, "languages[0]", "{err}");

        // ...but a null entry under a null map row is ignored.
        let null_entry_null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            Some(vec![false, true]),
            Some(vec![false, true]),
        );
        let batch = validator
            .build_record_batch(
                Arc::clone(&sealed_schema),
                vec![("languages", null_entry_null_row)],
            )
            .unwrap();
        validator.validate(&batch).unwrap();

        // Duplicate keys within one row cannot round-trip to a JSON
        // object and fail (JSON/Arrow parity).
        let dup = make_map_array(
            vec![0, 2],
            vec![Some("Rust"), Some("Rust")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", dup)])
            .unwrap_err();
        assert!(
            err.to_string().contains("duplicate map key `Rust`"),
            "{err}"
        );
        assert_eq!(err.path, "languages[0]", "{err}");

        // The same key in different rows is fine...
        let across_rows = make_map_array(
            vec![0, 1, 2],
            vec![Some("Rust"), Some("Rust")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), Some(2)])) as ArrayRef,
            None,
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", across_rows)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // ...and duplicates under a null map row are ignored.
        let dup_null_row = make_map_array(
            vec![0, 2, 3],
            vec![Some("Rust"), Some("Rust"), Some("Go")],
            Arc::new(arrow_array::UInt64Array::from(vec![
                Some(1),
                Some(2),
                Some(3),
            ])) as ArrayRef,
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(sealed_schema, vec![("languages", dup_null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn map_container_values_recurse_with_row_validity() {
        // SEV-2: the `expanded` mask must carry a valid map row's
        // validity into container values (`Table`/`List`/`Map`), so
        // nulls inside a value under a valid row fail while the same
        // nulls under a null map row are ignored (JSON parity). The
        // scalar `UInt64` cases above only hit the fallthrough arm.

        // --- Map(Table { street?, zip! }) ---
        let table_spec = map_spec(LogicalType::Table {
            fields: vec![
                ColumnSpec::new("street", LogicalType::Utf8, true, "S."),
                ColumnSpec::new("zip", LogicalType::Utf8, false, "Z."),
            ],
        });
        let validator = crate::Validator::strict(&table_spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&table_spec).unwrap());
        let addr_fields = || {
            arrow_schema::Fields::from(vec![
                Field::new("street", DataType::Utf8, true),
                Field::new("zip", DataType::Utf8, false),
            ])
        };
        // SAFETY (per arrays below): child lengths match; unchecked
        // because checked constructors reject the null `zip` under
        // test in a non-nullable field (as read from a file).
        let table_values = |streets: Vec<Option<&str>>, zips: Vec<Option<&str>>| -> ArrayRef {
            Arc::new(unsafe {
                StructArray::new_unchecked(
                    addr_fields(),
                    vec![
                        Arc::new(StringArray::from(streets)) as ArrayRef,
                        Arc::new(StringArray::from(zips)) as ArrayRef,
                    ],
                    None,
                )
            }) as ArrayRef
        };
        // Null in the non-nullable `zip` under a valid map row fails.
        let bad = make_map_array(
            vec![0, 2],
            vec![Some("home"), Some("work")],
            table_values(vec![Some("Main"), Some("1st")], vec![Some("12345"), None]),
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("zip"), "{err}");

        // The same null under a null map row is ignored; the valid
        // second row still validates.
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("home"), Some("work")],
            table_values(vec![Some("Main"), Some("1st")], vec![None, Some("12345")]),
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // --- Map(List<Utf8>) ---
        let list_spec = map_spec(LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        });
        let validator = crate::Validator::strict(&list_spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&list_spec).unwrap());
        let list_field = || Arc::new(Field::new("element", DataType::Utf8, false));
        // SAFETY: offsets monotone/in-bounds for `elements`; unchecked
        // because the checked constructor rejects the null element
        // under test (as read from a file).
        let list_values = |offsets: Vec<i32>, elements: Vec<Option<&str>>| -> ArrayRef {
            Arc::new(unsafe {
                ListArray::new_unchecked(
                    list_field(),
                    arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(offsets)),
                    Arc::new(StringArray::from(elements)) as ArrayRef,
                    None,
                )
            }) as ArrayRef
        };
        // Null element inside a valid map row's list fails.
        let bad = make_map_array(
            vec![0, 1],
            vec![Some("tags")],
            list_values(vec![0, 2], vec![Some("x"), None]),
            None,
            None,
        );
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");

        // The same null element under a null map row is ignored.
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("tags"), Some("more")],
            list_values(vec![0, 2, 3], vec![Some("x"), None, Some("y")]),
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // --- Map(Map<UInt64>) ---
        let map_spec_inner = map_spec(LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::UInt64),
        });
        let validator = crate::Validator::strict(&map_spec_inner).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&map_spec_inner).unwrap());
        // Inner values via the shared helper (itself unchecked).
        // Null value inside a valid outer row's inner map fails.
        let inner_bad = make_map_array(
            vec![0, 2],
            vec![Some("a"), Some("b")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None])) as ArrayRef,
            None,
            None,
        );
        let bad = make_map_array(vec![0, 1], vec![Some("outer")], inner_bad, None, None);
        let err = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null map value"), "{err}");

        // The same null under a null outer row is ignored (inner row
        // 0 sits under outer row 0; inner row 1 is fully valid).
        let inner = make_map_array(
            vec![0, 2, 3],
            vec![Some("a"), Some("b"), Some("a")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None, Some(2)])) as ArrayRef,
            None,
            None,
        );
        let null_row = make_map_array(
            vec![0, 1, 2],
            vec![Some("outer"), Some("outer2")],
            inner,
            Some(vec![false, true]),
            None,
        );
        let batch = validator
            .build_record_batch(sealed_schema, vec![("languages", null_row)])
            .unwrap();
        validator.validate(&batch).unwrap();
    }

    #[test]
    fn nullable_map_values_accept_nulls_but_present_containers_recurse() {
        // `nullable: true` opts map values into nullability: a null
        // value passes and skips recursion, while a present container
        // value is still checked recursively.
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    value: Box::new(LogicalType::UInt64),
                    nullable: true,
                },
                true,
                "L.",
            )],
        };
        let validator = crate::Validator::strict(&spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&spec).unwrap());
        let ok = make_map_array_nullable(
            vec![0, 3],
            vec![Some("a"), Some("b"), Some("c")],
            Arc::new(arrow_array::UInt64Array::from(vec![Some(1), None, Some(3)])) as ArrayRef,
            None,
            None,
            true,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", ok)])
            .unwrap();
        validator.validate(&batch).unwrap();

        // Map(List): entry `a` is a null list (passes); entry `b` is
        // a present list with a null element (fails).
        let list_spec = TableSchema {
            columns: vec![ColumnSpec::new(
                "languages",
                LogicalType::Map {
                    value: Box::new(LogicalType::List {
                        element: Box::new(LogicalType::Utf8),
                    }),
                    nullable: true,
                },
                true,
                "L.",
            )],
            ..spec.clone()
        };
        let validator = crate::Validator::strict(&list_spec).unwrap();
        let sealed_schema = Arc::new(crate::to_sealed_arrow_schema(&list_spec).unwrap());
        let list_field = Arc::new(Field::new("element", DataType::Utf8, false));
        // SAFETY: offsets monotone/in-bounds; row 0 is the null list.
        let lists = |elements: Vec<Option<&str>>| -> ArrayRef {
            Arc::new(unsafe {
                ListArray::new_unchecked(
                    list_field.clone(),
                    arrow::buffer::OffsetBuffer::new(arrow::buffer::ScalarBuffer::from(vec![
                        0, 0, 2,
                    ])),
                    Arc::new(StringArray::from(elements)) as ArrayRef,
                    Some(
                        vec![false, true]
                            .into_iter()
                            .collect::<arrow::buffer::NullBuffer>(),
                    ),
                )
            }) as ArrayRef
        };
        let ok = make_map_array_nullable(
            vec![0, 2],
            vec![Some("a"), Some("b")],
            lists(vec![Some("x"), Some("y")]),
            None,
            None,
            true,
        );
        let batch = validator
            .build_record_batch(Arc::clone(&sealed_schema), vec![("languages", ok)])
            .unwrap();
        validator.validate(&batch).unwrap();
        let bad = make_map_array_nullable(
            vec![0, 2],
            vec![Some("a"), Some("b")],
            lists(vec![Some("x"), None]),
            None,
            None,
            true,
        );
        let err = validator
            .build_record_batch(sealed_schema, vec![("languages", bad)])
            .unwrap_err();
        assert!(err.to_string().contains("null list element"), "{err}");
    }

    #[test]
    fn build_with_custom_mapper_uses_it_for_schema_and_arrays() {
        fn cik_mapper(
            name: &str,
            _params: &std::collections::BTreeMap<String, String>,
        ) -> Option<DataType> {
            (name == "cik").then_some(DataType::Int64)
        }
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "cik",
                LogicalType::custom_with_params("cik", [("digits", "10")]),
                true,
                "C.",
            )],
        };
        let schema = crate::to_sealed_arrow_schema_with_custom(&spec, cik_mapper).unwrap();
        let validator = crate::Validator::strict(&spec)
            .unwrap()
            .with_custom_mapper(cik_mapper);
        let batch = validator
            .build_record_batch(
                Arc::new(schema),
                vec![(
                    "cik",
                    Arc::new(arrow_array::Int64Array::from(vec![42])) as ArrayRef,
                )],
            )
            .unwrap();
        validator.validate(&batch).unwrap();

        // The default (Utf8) mapper rejects the Int64-mapped schema.
        let plain = crate::Validator::strict(&spec).unwrap();
        let schema = crate::to_sealed_arrow_schema_with_custom(&spec, cik_mapper).unwrap();
        let err = plain
            .build_record_batch(
                Arc::new(schema),
                vec![(
                    "cik",
                    Arc::new(arrow_array::Int64Array::from(vec![42])) as ArrayRef,
                )],
            )
            .unwrap_err();
        assert!(
            err.to_string().contains("expected Utf8, got Int64"),
            "{err}"
        );
    }

    #[test]
    fn defensive_guards_fire_on_forced_mismatched_arrays() {
        // Unreachable through `Validator` (construction + schema checks
        // fire first), so exercise the private workers directly: depth
        // cap and container downcasts must fail closed, never panic.
        let array: ArrayRef = Arc::new(BooleanArray::from(vec![true])) as ArrayRef;
        let mut deep = LogicalType::Utf8;
        for _ in 0..=MAX_NESTING_DEPTH {
            deep = LogicalType::List {
                element: Box::new(deep),
            };
        }
        let column = ColumnSpec::new("deep", deep, true, "D.");
        let err = check_array(&column, &array, &crate::DefaultMapper).unwrap_err();
        assert!(err.to_string().contains("exceeds"), "{err}");
        let err = check_values(
            &LogicalType::Utf8,
            &array,
            None,
            MAX_NESTING_DEPTH + 1,
            "deep",
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");
        let table = LogicalType::Table {
            fields: vec![ColumnSpec::new("x", LogicalType::Utf8, true, "X.")],
        };
        let err = check_values(&table, &array, None, 0, "t").unwrap_err();
        assert!(err.to_string().contains("expected struct array"), "{err}");
        let list = LogicalType::List {
            element: Box::new(LogicalType::Int32),
        };
        let err = check_values(&list, &array, None, 0, "l").unwrap_err();
        assert!(err.to_string().contains("expected list array"), "{err}");
        let map = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Int32),
        };
        let err = check_values(&map, &array, None, 0, "m").unwrap_err();
        assert!(err.to_string().contains("expected map array"), "{err}");
    }
}
