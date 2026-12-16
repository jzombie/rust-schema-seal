//! Optional Arrow mapping (`arrow` feature): [`LogicalType`] to `arrow-schema` types.
//!
//! The core crate is backend-agnostic on purpose — the lockfile never depends
//! on `arrow-rs`, so dependency upgrades never look like schema changes. This
//! module is the single shared converter so projects don't each copy-paste
//! their own `to_arrow_type` (drift risk). It is default-off: enable with
//! `--features arrow`.
//!
//! Semantics mirror the infallible [`crate::arrow_type_name`] renderer
//! (scalars 1:1, `Table` to `Struct`, `Custom` defaults to `Utf8`), except
//! that real `DataType` construction cannot truncate: tables nested deeper
//! than [`crate::MAX_NESTING_DEPTH`] on unvalidated inputs return
//! [`crate::SealError::BadType`] instead of a lossy placeholder. Seal (and
//! therefore validate) before converting; the depth check here is only a
//! stack-safety guard for unvalidated trees.
//!
//! Projects needing narrower physical types for domain scalars should use the
//! `*_with_custom` variants with a mapper like
//! `|name, params| match name { "cik" => Some(DataType::Utf8), _ => None }`
//! (`None` falls back to the `Utf8` default).
//!
//! Runtime contract: [`to_sealed_arrow_schema`] derives the schema producers
//! actually write: base fields plus per-column descriptions as field
//! metadata and the `schema_seal.*` stamp in top-level metadata, both of
//! which `ArrowWriter` persists in the Parquet footer. [`validate_arrow_schema`]
//! enforces a spec against any assembled schema (generated or hand-built).
//! Batch-level enforcement lives in `arrow_batch` (`arrow-array` feature).

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow_schema::{DataType, Field, IntervalUnit, Schema as ArrowSchema, TimeUnit};

use crate::validate::ValidationFailure;
use crate::{ColumnSpec, LogicalType, SealError, TableSchema, MAX_NESTING_DEPTH};

/// Shared unsized mapper behind the generic `*_with_custom` public boundary.
/// Kept private: public functions take `impl Fn(...)` so callers pass plain
/// closures, and coerce to `&dyn Fn(...)` only inside the recursive helpers
/// (avoiding recursive monomorphization).
type CustomMapper<'a> = dyn Fn(&str, &BTreeMap<String, String>) -> Option<DataType> + 'a;

/// Top-level Arrow schema metadata key: locked schema `id`. Stamped by
/// [`to_sealed_arrow_schema`], checked by [`validate_arrow_schema`], and
/// mirrored as Parquet footer key-value metadata by batch consumers
/// (e.g. `WriterProperties::set_key_value_metadata`).
pub const META_SCHEMA_SEAL_ID: &str = "schema_seal.id";
/// Top-level Arrow schema metadata key: locked schema `version`.
pub const META_SCHEMA_SEAL_VERSION: &str = "schema_seal.version";
/// Top-level Arrow schema metadata key: SHA-256 fingerprint (hex) of the
/// canonical spec bytes.
pub const META_SCHEMA_SEAL_FINGERPRINT: &str = "schema_seal.fingerprint";
/// Field metadata key carrying [`ColumnSpec::description`], attached by
/// [`to_sealed_arrow_schema`] and persisted by `ArrowWriter` in the Parquet
/// footer (surfaces as `field.metadata["description"]` in pyarrow/HF datasets).
pub const FIELD_METADATA_DESCRIPTION: &str = "description";

/// Map a [`LogicalType`] to an Arrow [`DataType`].
///
/// `Custom` scalars default to `Utf8` storage. For explicit per-name control,
/// use [`to_arrow_type_with_custom`]. Errors only on tables nested deeper
/// than [`MAX_NESTING_DEPTH`] (unvalidated input guard).
pub fn to_arrow_type(lt: &LogicalType) -> Result<DataType, SealError> {
    to_arrow_type_with_custom(lt, |_, _| None)
}

/// Map a [`LogicalType`] to an Arrow [`DataType`], with per-name [`Custom`](LogicalType::Custom)
/// control.
///
/// The `custom` mapper is consulted for every `Custom` scalar; returning
/// `None` falls back to `Utf8` storage. Errors only on tables nested deeper
/// than [`MAX_NESTING_DEPTH`] (unvalidated input guard).
pub fn to_arrow_type_with_custom(
    lt: &LogicalType,
    custom: impl Fn(&str, &BTreeMap<String, String>) -> Option<DataType>,
) -> Result<DataType, SealError> {
    to_arrow_type_depth(lt, &custom, 0)
}

fn to_arrow_type_depth(
    lt: &LogicalType,
    custom: &CustomMapper<'_>,
    depth: usize,
) -> Result<DataType, SealError> {
    match lt {
        LogicalType::Null => Ok(DataType::Null),
        LogicalType::Boolean => Ok(DataType::Boolean),
        LogicalType::Int8 => Ok(DataType::Int8),
        LogicalType::Int16 => Ok(DataType::Int16),
        LogicalType::Int32 => Ok(DataType::Int32),
        LogicalType::Int64 => Ok(DataType::Int64),
        LogicalType::UInt8 => Ok(DataType::UInt8),
        LogicalType::UInt16 => Ok(DataType::UInt16),
        LogicalType::UInt32 => Ok(DataType::UInt32),
        LogicalType::UInt64 => Ok(DataType::UInt64),
        LogicalType::Float16 => Ok(DataType::Float16),
        LogicalType::Float32 => Ok(DataType::Float32),
        LogicalType::Float64 => Ok(DataType::Float64),
        LogicalType::Decimal128 { precision, scale } => {
            Ok(DataType::Decimal128(*precision, *scale))
        }
        LogicalType::Decimal256 { precision, scale } => {
            Ok(DataType::Decimal256(*precision, *scale))
        }
        LogicalType::Utf8 => Ok(DataType::Utf8),
        LogicalType::LargeUtf8 => Ok(DataType::LargeUtf8),
        LogicalType::Binary => Ok(DataType::Binary),
        LogicalType::LargeBinary => Ok(DataType::LargeBinary),
        LogicalType::Date32 => Ok(DataType::Date32),
        LogicalType::Date64 => Ok(DataType::Date64),
        LogicalType::Time32Seconds => Ok(DataType::Time32(TimeUnit::Second)),
        LogicalType::Time32Millis => Ok(DataType::Time32(TimeUnit::Millisecond)),
        LogicalType::Time64Micros => Ok(DataType::Time64(TimeUnit::Microsecond)),
        LogicalType::Time64Nanos => Ok(DataType::Time64(TimeUnit::Nanosecond)),
        LogicalType::TimestampSecondsUtc => {
            Ok(DataType::Timestamp(TimeUnit::Second, Some("UTC".into())))
        }
        LogicalType::TimestampMillisUtc => Ok(DataType::Timestamp(
            TimeUnit::Millisecond,
            Some("UTC".into()),
        )),
        LogicalType::TimestampMicrosUtc => Ok(DataType::Timestamp(
            TimeUnit::Microsecond,
            Some("UTC".into()),
        )),
        LogicalType::TimestampNanosUtc => Ok(DataType::Timestamp(
            TimeUnit::Nanosecond,
            Some("UTC".into()),
        )),
        LogicalType::DurationSeconds => Ok(DataType::Duration(TimeUnit::Second)),
        LogicalType::DurationMillis => Ok(DataType::Duration(TimeUnit::Millisecond)),
        LogicalType::DurationMicros => Ok(DataType::Duration(TimeUnit::Microsecond)),
        LogicalType::DurationNanos => Ok(DataType::Duration(TimeUnit::Nanosecond)),
        LogicalType::IntervalYearMonth => Ok(DataType::Interval(IntervalUnit::YearMonth)),
        LogicalType::IntervalDayTime => Ok(DataType::Interval(IntervalUnit::DayTime)),
        LogicalType::IntervalMonthDayNano => Ok(DataType::Interval(IntervalUnit::MonthDayNano)),
        LogicalType::Custom { name, params } => Ok(custom(name, params).unwrap_or(DataType::Utf8)),
        LogicalType::List { element } => {
            // Element nullability is not modeled: list items are required.
            // Depth counts like tables so unvalidated inputs can't recurse
            // past [`MAX_NESTING_DEPTH`].
            let list_depth = depth + 1;
            if list_depth > MAX_NESTING_DEPTH {
                return Err(SealError::BadType(format!(
                    "nested list depth {list_depth} exceeds max {MAX_NESTING_DEPTH}"
                )));
            }
            let inner = to_arrow_type_depth(element, custom, list_depth)?;
            Ok(DataType::List(Arc::new(Field::new(
                "element", inner, false,
            ))))
        }
        LogicalType::Table { fields } => {
            let table_depth = depth + 1;
            if table_depth > MAX_NESTING_DEPTH {
                return Err(SealError::BadType(format!(
                    "nested table depth {table_depth} exceeds max {MAX_NESTING_DEPTH}"
                )));
            }
            let arrow_fields: Result<Vec<Field>, SealError> = fields
                .iter()
                .map(|f| to_arrow_field_depth(f, custom, table_depth))
                .collect();
            Ok(DataType::Struct(arrow_fields?.into()))
        }
    }
}

/// Map a [`ColumnSpec`] to an Arrow [`Field`], preserving name and nullability.
///
/// `Custom` scalars default to `Utf8` storage; see [`to_arrow_field_with_custom`].
/// Errors only on tables nested deeper than [`MAX_NESTING_DEPTH`].
pub fn to_arrow_field(col: &ColumnSpec) -> Result<Field, SealError> {
    to_arrow_field_with_custom(col, |_, _| None)
}

/// Map a [`ColumnSpec`] to an Arrow [`Field`], with per-name [`Custom`](LogicalType::Custom)
/// control (see [`to_arrow_type_with_custom`]).
pub fn to_arrow_field_with_custom(
    col: &ColumnSpec,
    custom: impl Fn(&str, &BTreeMap<String, String>) -> Option<DataType>,
) -> Result<Field, SealError> {
    to_arrow_field_depth(col, &custom, 0)
}

fn to_arrow_field_depth(
    col: &ColumnSpec,
    custom: &CustomMapper<'_>,
    depth: usize,
) -> Result<Field, SealError> {
    Ok(Field::new(
        &col.name,
        to_arrow_type_depth(&col.logical_type, custom, depth)?,
        col.nullable,
    ))
}

/// Derive the runtime Arrow [`ArrowSchema`] from a verified [`TableSchema`].
///
/// Column order and nullability are preserved (`order_significant` schemas map
/// to ordered `Struct` fields). `Custom` scalars default to `Utf8` storage;
/// see [`to_arrow_schema_with_custom`]. Errors only on tables nested deeper
/// than [`MAX_NESTING_DEPTH`].
pub fn to_arrow_schema(spec: &TableSchema) -> Result<ArrowSchema, SealError> {
    to_arrow_schema_with_custom(spec, |_, _| None)
}

/// Derive the runtime Arrow [`ArrowSchema`] from a verified [`TableSchema`],
/// with per-name [`Custom`](LogicalType::Custom) control
/// (see [`to_arrow_type_with_custom`]).
pub fn to_arrow_schema_with_custom(
    spec: &TableSchema,
    custom: impl Fn(&str, &BTreeMap<String, String>) -> Option<DataType>,
) -> Result<ArrowSchema, SealError> {
    let fields: Result<Vec<Field>, SealError> = spec
        .columns
        .iter()
        .map(|c| to_arrow_field_depth(c, &custom, 0))
        .collect();
    Ok(ArrowSchema::new(fields?))
}

/// Derive the sealed runtime Arrow [`ArrowSchema`]: like [`to_arrow_schema`],
/// plus each column's `description` re-attached as field metadata
/// ([`FIELD_METADATA_DESCRIPTION`]) and the seal stamped into the top-level
/// metadata ([`META_SCHEMA_SEAL_ID`] / [`META_SCHEMA_SEAL_VERSION`] /
/// [`META_SCHEMA_SEAL_FINGERPRINT`]). `ArrowWriter` persists both in the
/// Parquet footer, so every shard carries the contract it was written under.
/// [`to_arrow_schema`] itself stays stamp-free for existing consumers.
pub fn to_sealed_arrow_schema(spec: &TableSchema) -> Result<ArrowSchema, SealError> {
    to_sealed_arrow_schema_with_custom(spec, |_, _| None)
}

/// Sealed variant of [`to_arrow_schema_with_custom`] (see
/// [`to_sealed_arrow_schema`]).
pub fn to_sealed_arrow_schema_with_custom(
    spec: &TableSchema,
    custom: impl Fn(&str, &BTreeMap<String, String>) -> Option<DataType>,
) -> Result<ArrowSchema, SealError> {
    let derived = to_arrow_schema_with_custom(spec, custom)?;
    // The description attach below is positional: refuse (instead of
    // silently misattaching) if the base converter ever changes field
    // count, order, or names.
    if derived.fields().len() != spec.columns.len() {
        return Err(SealError::InvalidSchema(format!(
            "spec `{}`: Arrow conversion changed field count ({} -> {})",
            spec.id,
            spec.columns.len(),
            derived.fields().len()
        )));
    }
    let mut fields = Vec::with_capacity(spec.columns.len());
    for (field, column) in derived.fields().iter().zip(&spec.columns) {
        if field.name() != &column.name {
            return Err(SealError::InvalidSchema(format!(
                "spec `{}`: Arrow conversion reordered fields at `{}`",
                spec.id, column.name
            )));
        }
        let mut field = (**field).clone();
        if let Some(description) = &column.description {
            // Merge into any metadata the base converter produced.
            let mut metadata = field.metadata().clone();
            metadata.insert(FIELD_METADATA_DESCRIPTION.to_string(), description.clone());
            field = field.with_metadata(metadata);
        }
        fields.push(field);
    }
    let mut metadata = derived.metadata().clone();
    metadata.insert(META_SCHEMA_SEAL_ID.to_string(), spec.id.clone());
    metadata.insert(META_SCHEMA_SEAL_VERSION.to_string(), spec.version.clone());
    metadata.insert(
        META_SCHEMA_SEAL_FINGERPRINT.to_string(),
        spec.fingerprint_hex(),
    );
    Ok(ArrowSchema::new_with_metadata(fields, metadata))
}

fn validation_failure(path: impl Into<String>, message: impl Into<String>) -> ValidationFailure {
    ValidationFailure {
        path: path.into(),
        message: message.into(),
    }
}

/// Expected `DataType` for one column under the default mapping
/// (`Custom` defaults to `Utf8`, as in [`to_arrow_type`]). Schemas built via
/// the `*_with_custom` converters validate their fields directly instead.
fn expected_data_type(
    spec: &TableSchema,
    column: &ColumnSpec,
) -> Result<DataType, ValidationFailure> {
    to_arrow_type(&column.logical_type)
        .map_err(|e| validation_failure(column.name.clone(), format!("spec `{}`: {e}", spec.id)))
}

fn check_field(
    spec: &TableSchema,
    column: &ColumnSpec,
    actual: &Field,
) -> Result<(), ValidationFailure> {
    let expected = expected_data_type(spec, column)?;
    if actual.data_type() != &expected {
        return Err(validation_failure(
            column.name.clone(),
            format!(
                "column `{}` expected {expected:?}, got {:?}",
                column.name,
                actual.data_type()
            ),
        ));
    }
    if actual.is_nullable() != column.nullable {
        return Err(validation_failure(
            column.name.clone(),
            format!(
                "column `{}` nullability mismatch (expected field nullable={}, got {})",
                column.name,
                column.nullable,
                actual.is_nullable()
            ),
        ));
    }
    Ok(())
}

/// Enforce `spec` against an Arrow schema: column count, field names/types/
/// nullability, and the seal stamp ([`META_SCHEMA_SEAL_ID`] /
/// [`META_SCHEMA_SEAL_VERSION`] / [`META_SCHEMA_SEAL_FINGERPRINT`]).
///
/// Positional matching when `order_significant` is true; name lookup when
/// false. Types use the default mapping (see `expected_data_type`).
/// Re-fingerprints `spec` per call: throughput-sensitive callers that
/// validate per batch should cache the digest and use
/// [`validate_arrow_schema_with_fingerprint`].
pub fn validate_arrow_schema(
    spec: &TableSchema,
    actual: &ArrowSchema,
) -> Result<(), ValidationFailure> {
    validate_arrow_schema_with_fingerprint(spec, &spec.fingerprint_hex(), actual)
}

/// [`validate_arrow_schema`] with a caller-cached `fingerprint_hex`
/// (the caller guarantees it equals `spec.fingerprint_hex()`), so hot paths
/// hashing once at startup pay no per-call SHA-256.
pub fn validate_arrow_schema_with_fingerprint(
    spec: &TableSchema,
    fingerprint_hex: &str,
    actual: &ArrowSchema,
) -> Result<(), ValidationFailure> {
    // Reject duplicate spec column names unconditionally, before any
    // matching: in the unordered branch a duplicated name would otherwise
    // resolve the same actual field twice and silently ignore an extra
    // field that happens to fill the length check.
    {
        use std::collections::HashSet;
        let mut seen = HashSet::with_capacity(spec.columns.len());
        for column in &spec.columns {
            if !seen.insert(column.name.as_str()) {
                return Err(validation_failure(
                    column.name.clone(),
                    format!(
                        "duplicate column name `{}` in spec `{}`",
                        column.name, spec.id
                    ),
                ));
            }
        }
    }
    if actual.fields().len() != spec.columns.len() {
        return Err(validation_failure(
            spec.id.clone(),
            format!(
                "expected {} columns, got {}",
                spec.columns.len(),
                actual.fields().len()
            ),
        ));
    }
    if spec.order_significant {
        for (i, (actual_field, column)) in actual.fields().iter().zip(&spec.columns).enumerate() {
            if actual_field.name() != &column.name {
                return Err(validation_failure(
                    column.name.clone(),
                    format!(
                        "column {i} expected `{}`, got `{}`",
                        column.name,
                        actual_field.name()
                    ),
                ));
            }
            check_field(spec, column, actual_field)?;
        }
    } else {
        for column in &spec.columns {
            let actual_field = actual.field_with_name(&column.name).map_err(|e| {
                validation_failure(
                    column.name.clone(),
                    format!("expected field `{}` exactly once: {e}", column.name),
                )
            })?;
            check_field(spec, column, actual_field)?;
        }
    }
    for (key, expected) in [
        (META_SCHEMA_SEAL_ID, spec.id.as_str()),
        (META_SCHEMA_SEAL_VERSION, spec.version.as_str()),
        (META_SCHEMA_SEAL_FINGERPRINT, fingerprint_hex),
    ] {
        if actual.metadata().get(key).map(String::as_str) != Some(expected) {
            return Err(validation_failure(
                key,
                format!("missing or mismatched seal (expected {expected})"),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn col(name: &str, lt: LogicalType) -> ColumnSpec {
        ColumnSpec::new(name, lt, true, "T.")
    }

    #[test]
    fn scalars_map_one_to_one() {
        assert_eq!(to_arrow_type(&LogicalType::Int64).unwrap(), DataType::Int64);
        assert_eq!(to_arrow_type(&LogicalType::Utf8).unwrap(), DataType::Utf8);
        assert_eq!(
            to_arrow_type(&LogicalType::Decimal128 {
                precision: 10,
                scale: 2
            })
            .unwrap(),
            DataType::Decimal128(10, 2)
        );
        assert_eq!(
            to_arrow_type(&LogicalType::TimestampNanosUtc).unwrap(),
            DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into()))
        );
    }

    #[test]
    fn every_scalar_arm_maps() {
        // One assertion per match arm in `to_arrow_type_depth`: untested
        // arms are untested code, so cover them all, not just a sample.
        let cases: Vec<(LogicalType, DataType)> = vec![
            (LogicalType::Null, DataType::Null),
            (LogicalType::Boolean, DataType::Boolean),
            (LogicalType::Int8, DataType::Int8),
            (LogicalType::Int16, DataType::Int16),
            (LogicalType::Int32, DataType::Int32),
            (LogicalType::Int64, DataType::Int64),
            (LogicalType::UInt8, DataType::UInt8),
            (LogicalType::UInt16, DataType::UInt16),
            (LogicalType::UInt32, DataType::UInt32),
            (LogicalType::UInt64, DataType::UInt64),
            (LogicalType::Float16, DataType::Float16),
            (LogicalType::Float32, DataType::Float32),
            (LogicalType::Float64, DataType::Float64),
            (
                LogicalType::Decimal128 {
                    precision: 10,
                    scale: 2,
                },
                DataType::Decimal128(10, 2),
            ),
            (
                LogicalType::Decimal256 {
                    precision: 20,
                    scale: 2,
                },
                DataType::Decimal256(20, 2),
            ),
            (LogicalType::Utf8, DataType::Utf8),
            (LogicalType::LargeUtf8, DataType::LargeUtf8),
            (LogicalType::Binary, DataType::Binary),
            (LogicalType::LargeBinary, DataType::LargeBinary),
            (LogicalType::Date32, DataType::Date32),
            (LogicalType::Date64, DataType::Date64),
            (
                LogicalType::Time32Seconds,
                DataType::Time32(TimeUnit::Second),
            ),
            (
                LogicalType::Time32Millis,
                DataType::Time32(TimeUnit::Millisecond),
            ),
            (
                LogicalType::Time64Micros,
                DataType::Time64(TimeUnit::Microsecond),
            ),
            (
                LogicalType::Time64Nanos,
                DataType::Time64(TimeUnit::Nanosecond),
            ),
            (
                LogicalType::TimestampSecondsUtc,
                DataType::Timestamp(TimeUnit::Second, Some("UTC".into())),
            ),
            (
                LogicalType::TimestampMillisUtc,
                DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into())),
            ),
            (
                LogicalType::TimestampMicrosUtc,
                DataType::Timestamp(TimeUnit::Microsecond, Some("UTC".into())),
            ),
            (
                LogicalType::TimestampNanosUtc,
                DataType::Timestamp(TimeUnit::Nanosecond, Some("UTC".into())),
            ),
            (
                LogicalType::DurationSeconds,
                DataType::Duration(TimeUnit::Second),
            ),
            (
                LogicalType::DurationMillis,
                DataType::Duration(TimeUnit::Millisecond),
            ),
            (
                LogicalType::DurationMicros,
                DataType::Duration(TimeUnit::Microsecond),
            ),
            (
                LogicalType::DurationNanos,
                DataType::Duration(TimeUnit::Nanosecond),
            ),
            (
                LogicalType::IntervalYearMonth,
                DataType::Interval(IntervalUnit::YearMonth),
            ),
            (
                LogicalType::IntervalDayTime,
                DataType::Interval(IntervalUnit::DayTime),
            ),
            (
                LogicalType::IntervalMonthDayNano,
                DataType::Interval(IntervalUnit::MonthDayNano),
            ),
        ];
        for (lt, expected) in &cases {
            assert_eq!(&to_arrow_type(lt).unwrap(), expected, "{}", lt.as_str());
        }
        // `List` wraps its element in a non-nullable `element` field.
        match to_arrow_type(&LogicalType::List {
            element: Box::new(LogicalType::Int32),
        })
        .unwrap()
        {
            DataType::List(field) => {
                assert_eq!(field.name(), "element");
                assert_eq!(field.data_type(), &DataType::Int32);
                assert!(!field.is_nullable());
            }
            other => panic!("expected List, got {other:?}"),
        }
        // Over-depth lists error instead of recursing.
        let mut deep = LogicalType::Utf8;
        for _ in 0..=MAX_NESTING_DEPTH {
            deep = LogicalType::List {
                element: Box::new(deep),
            };
        }
        assert!(matches!(to_arrow_type(&deep), Err(SealError::BadType(_))));
    }

    #[test]
    fn nested_table_maps_to_struct() {
        let lt = LogicalType::Table {
            fields: vec![
                col("street", LogicalType::Utf8),
                col("zip", LogicalType::Utf8),
            ],
        };
        match to_arrow_type(&lt).unwrap() {
            DataType::Struct(fields) => {
                assert_eq!(fields.len(), 2);
                assert_eq!(fields[0].name(), "street");
                assert_eq!(fields[1].name(), "zip");
            }
            other => panic!("expected Struct, got {other:?}"),
        }
    }

    #[test]
    fn custom_defaults_to_utf8_with_hook_override() {
        let lt = LogicalType::custom("cik");
        assert_eq!(to_arrow_type(&lt).unwrap(), DataType::Utf8);
        let mapped = to_arrow_type_with_custom(&lt, |name, _| match name {
            "cik" => Some(DataType::LargeUtf8),
            _ => None,
        })
        .unwrap();
        assert_eq!(mapped, DataType::LargeUtf8);
        // Unmatched names still fall back to Utf8.
        let fallback = to_arrow_type_with_custom(&lt, |_, _| None).unwrap();
        assert_eq!(fallback, DataType::Utf8);
    }

    #[test]
    fn custom_mapper_propagates_through_nested_tables() {
        use std::cell::RefCell;
        let seen: RefCell<Vec<(String, BTreeMap<String, String>)>> = RefCell::new(Vec::new());
        let spec = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec::new(
                "addr",
                LogicalType::Table {
                    fields: vec![col(
                        "code",
                        LogicalType::custom_with_params("cik", [("digits", "10")]),
                    )],
                },
                true,
                "T.",
            )],
        };
        let schema = to_arrow_schema_with_custom(&spec, |name, params| {
            seen.borrow_mut().push((name.to_string(), params.clone()));
            match name {
                "cik" => Some(DataType::Int64),
                _ => None,
            }
        })
        .unwrap();
        // Both the custom name and its params must reach the closure.
        assert_eq!(
            *seen.borrow(),
            vec![(
                "cik".to_string(),
                BTreeMap::from([("digits".to_string(), "10".to_string())])
            )],
            "mapper must observe nested custom name + params"
        );
        // The override must land on the inner Struct field, not just top level.
        match schema.field(0).data_type() {
            DataType::Struct(inner) => {
                assert_eq!(inner.len(), 1);
                assert_eq!(inner[0].name(), "code");
                assert_eq!(inner[0].data_type(), &DataType::Int64);
            }
            other => panic!("expected Struct column, got {other:?}"),
        }
        // Field-level variant propagates identically.
        let field = to_arrow_field_with_custom(&spec.columns[0], |name, _| match name {
            "cik" => Some(DataType::Int64),
            _ => None,
        })
        .unwrap();
        match field.data_type() {
            DataType::Struct(inner) => {
                assert_eq!(inner[0].data_type(), &DataType::Int64);
            }
            other => panic!("expected Struct field, got {other:?}"),
        }
    }

    #[test]
    fn schema_preserves_order_and_nullability() {
        let spec = TableSchema {
            id: "s".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                ColumnSpec::new("a", LogicalType::Utf8, false, "A."),
                ColumnSpec::new("b", LogicalType::Int64, true, "B."),
            ],
        };
        let schema = to_arrow_schema(&spec).unwrap();
        assert_eq!(schema.fields().len(), 2);
        assert_eq!(schema.field(0).name(), "a");
        assert!(!schema.field(0).is_nullable());
        assert!(schema.field(1).is_nullable());
    }

    #[test]
    fn over_depth_mapping_errors_instead_of_recursing() {
        // Exact MAX_NESTING_DEPTH succeeds (off-by-one guard).
        let mut at_max = LogicalType::Utf8;
        for i in (0..MAX_NESTING_DEPTH).rev() {
            at_max = LogicalType::Table {
                fields: vec![col(&format!("lvl{i}"), at_max)],
            };
        }
        assert!(
            matches!(to_arrow_type(&at_max), Ok(DataType::Struct(_))),
            "exact MAX_NESTING_DEPTH must map successfully"
        );
        // MAX_NESTING_DEPTH + 1 errors instead of recursing.
        let mut inner = LogicalType::Utf8;
        for i in (0..=MAX_NESTING_DEPTH).rev() {
            inner = LogicalType::Table {
                fields: vec![col(&format!("lvl{i}"), inner)],
            };
        }
        assert!(matches!(to_arrow_type(&inner), Err(SealError::BadType(_))));
    }

    fn seal_spec(order_significant: bool) -> TableSchema {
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

    fn rebuild(schema: &ArrowSchema, fields: Vec<Field>) -> ArrowSchema {
        ArrowSchema::new_with_metadata(fields, schema.metadata().clone())
    }

    fn cloned_fields(schema: &ArrowSchema) -> Vec<Field> {
        schema.fields().iter().map(|f| (**f).clone()).collect()
    }

    #[test]
    fn sealed_schema_stamps_seal_and_descriptions() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        assert_eq!(
            sealed
                .metadata()
                .get(META_SCHEMA_SEAL_ID)
                .map(String::as_str),
            Some("demo")
        );
        assert_eq!(
            sealed
                .metadata()
                .get(META_SCHEMA_SEAL_VERSION)
                .map(String::as_str),
            Some("1")
        );
        assert_eq!(
            sealed
                .metadata()
                .get(META_SCHEMA_SEAL_FINGERPRINT)
                .map(String::as_str),
            Some(spec.fingerprint_hex().as_str())
        );
        for (field, description) in sealed.fields().iter().zip(["T.", "C.", "A."]) {
            assert_eq!(
                field
                    .metadata()
                    .get(FIELD_METADATA_DESCRIPTION)
                    .map(String::as_str),
                Some(description)
            );
        }
        // The plain converter stays stamp- and description-free.
        let plain = to_arrow_schema(&spec).unwrap();
        assert!(plain.metadata().get(META_SCHEMA_SEAL_ID).is_none());
        assert!(plain
            .field(0)
            .metadata()
            .get(FIELD_METADATA_DESCRIPTION)
            .is_none());
        validate_arrow_schema(&spec, &sealed).unwrap();
    }

    #[test]
    fn validate_arrow_schema_rejects_drift() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();

        // Column count.
        let mut fields = cloned_fields(&sealed);
        fields.pop();
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(
            err.to_string().contains("expected 3 columns, got 2"),
            "{err}"
        );

        // Positional order (order_significant).
        let mut fields = cloned_fields(&sealed);
        fields.swap(0, 1);
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(
            err.to_string()
                .contains("column 0 expected `ticker`, got `cik`"),
            "{err}"
        );

        // Type.
        let mut fields = cloned_fields(&sealed);
        let f = &fields[1];
        fields[1] = Field::new(f.name(), DataType::Int64, f.is_nullable())
            .with_metadata(f.metadata().clone());
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `cik` expected Utf8, got Int64"),
            "{err}"
        );

        // Nullability, both directions.
        let mut fields = cloned_fields(&sealed);
        let f = &fields[1];
        fields[1] =
            Field::new(f.name(), f.data_type().clone(), false).with_metadata(f.metadata().clone());
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `cik` nullability mismatch"),
            "{err}"
        );
        let mut fields = cloned_fields(&sealed);
        let f = &fields[0];
        fields[0] =
            Field::new(f.name(), f.data_type().clone(), true).with_metadata(f.metadata().clone());
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(
            err.to_string()
                .contains("column `ticker` nullability mismatch"),
            "{err}"
        );

        // Seal stamp: missing, wrong version, wrong fingerprint.
        let bare = ArrowSchema::new(cloned_fields(&sealed));
        let err = validate_arrow_schema(&spec, &bare).unwrap_err();
        assert!(err.to_string().contains("schema_seal.id"), "{err}");

        let mut meta = sealed.metadata().clone();
        meta.insert(META_SCHEMA_SEAL_VERSION.to_string(), "999".to_string());
        let wrong_version = ArrowSchema::new_with_metadata(cloned_fields(&sealed), meta);
        let err = validate_arrow_schema(&spec, &wrong_version).unwrap_err();
        assert!(
            err.to_string()
                .contains("missing or mismatched seal (expected 1)"),
            "{err}"
        );

        let err = validate_arrow_schema_with_fingerprint(&spec, "00", &sealed).unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
    }

    #[test]
    fn validate_arrow_schema_unordered_matches_by_name() {
        let spec = seal_spec(false);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();

        let mut fields = cloned_fields(&sealed);
        fields.reverse();
        validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap();

        let mut fields = cloned_fields(&sealed);
        let f = &fields[1];
        fields[1] = Field::new("ciq", f.data_type().clone(), f.is_nullable())
            .with_metadata(f.metadata().clone());
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(
            err.to_string()
                .contains("expected field `cik` exactly once"),
            "{err}"
        );
    }

    #[test]
    fn validate_arrow_schema_rejects_duplicate_spec_columns() {
        // Duplicate spec names must fail instead of resolving `a` twice
        // and silently ignoring the undeclared `extra` field (which
        // would otherwise satisfy the length check).
        let spec = TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: false,
            columns: vec![col("a", LogicalType::Utf8), col("a", LogicalType::Utf8)],
        };
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        let mut fields = cloned_fields(&sealed);
        let f = &fields[1];
        fields[1] = Field::new("extra", f.data_type().clone(), f.is_nullable())
            .with_metadata(f.metadata().clone());
        let err = validate_arrow_schema(&spec, &rebuild(&sealed, fields)).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(err.to_string().contains("`a`"), "{err}");
    }
}
