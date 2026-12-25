//! Optional Arrow mapping (`arrow` feature): [`LogicalType`] to `arrow-schema` types.
//!
//! The core crate is backend-agnostic on purpose — the lockfile never depends
//! on `arrow-rs`, so dependency upgrades never look like schema changes. This
//! module is the single shared converter so projects don't each copy-paste
//! their own `to_arrow_type` (drift risk). It is default-off: enable with
//! `--features arrow`.
//!
//! Semantics mirror the infallible [`crate::arrow_type_name`] renderer
//! (scalars 1:1, `Table` to `Struct`, `List` to `List`, `Map` to `Map`
//! with `Utf8` keys and value nullability from the map's `nullable`
//! flag, `Custom` defaults to `Utf8`), except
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
//! which `ArrowWriter` embeds in the Parquet footer. Enforcement is the
//! unified [`crate::Validator`] through `Validate<ArrowSchema>` (mode,
//! stamp policy, and custom mapper carried as data), plus [`Stamped`] for
//! pairing a schema with external metadata when a container reader drops
//! top-level schema metadata (Parquet readers do). Batch-level enforcement
//! lives in `arrow_batch` (`arrow-array` feature). Field descriptions are
//! advisory write-side documentation: validation never fails because an
//! external writer stripped them. The `schema_seal.fingerprint` stamp is
//! an unauthenticated contract pin; cryptographic authenticity is the
//! `SealedFile` / trust-store layer, not this module.

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow_schema::{DataType, Field, IntervalUnit, Schema as ArrowSchema, TimeUnit};

use crate::validate::{
    DefaultMapper, StampPolicy, Validate, ValidationFailure, ValidationMode, Validator,
};
use crate::{ColumnSpec, LogicalType, SealError, TableSchema, MAX_NESTING_DEPTH};

/// Shared unsized mapper behind the generic `*_with_custom` public boundary.
/// Kept private: public functions take `impl Fn(...)` so callers pass plain
/// closures, and coerce to `&dyn Fn(...)` only inside the recursive helpers
/// (avoiding recursive monomorphization).
type CustomMapper<'a> = dyn Fn(&str, &BTreeMap<String, String>) -> Option<DataType> + 'a;

/// Physical-type mapper for `Custom` scalars, carried by
/// [`Validator`] so derivation (`to_arrow_schema`),
/// validation, and batch building share one mapping. Returning `None`
/// falls back to the documented default `Utf8` storage.
pub trait CustomTypeMapper {
    fn map_custom(&self, name: &str, params: &BTreeMap<String, String>) -> Option<DataType>;
}

impl CustomTypeMapper for DefaultMapper {
    fn map_custom(&self, _name: &str, _params: &BTreeMap<String, String>) -> Option<DataType> {
        None
    }
}

impl<F> CustomTypeMapper for F
where
    F: Fn(&str, &BTreeMap<String, String>) -> Option<DataType>,
{
    fn map_custom(&self, name: &str, params: &BTreeMap<String, String>) -> Option<DataType> {
        self(name, params)
    }
}

/// Read-only string-keyed metadata source for stamp lookup: Arrow schema
/// metadata, Parquet footer key-value metadata (via the `parquet`
/// feature's `FileMetaData` impl), or plain maps/slices built by hand.
pub trait MetadataMap {
    /// Value for `key`, or `None` when absent (a present-but-valueless
    /// entry also reads as absent).
    fn get_meta(&self, key: &str) -> Option<&str>;
}

impl MetadataMap for BTreeMap<String, String> {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl MetadataMap for std::collections::HashMap<String, String> {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.get(key).map(String::as_str)
    }
}

impl MetadataMap for [(String, String)] {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str())
    }
}

impl MetadataMap for Vec<(String, String)> {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.as_slice().get_meta(key)
    }
}

impl MetadataMap for [(&str, Option<&str>)] {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.iter().find(|(k, _)| *k == key).and_then(|(_, v)| *v)
    }
}

impl MetadataMap for [(&str, String)] {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.iter()
            .find(|(k, _)| *k == key)
            .map(|(_, v)| v.as_str())
    }
}

impl MetadataMap for [(&str, &str)] {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.iter().find(|(k, _)| *k == key).map(|(_, v)| *v)
    }
}

impl<T: MetadataMap + ?Sized> MetadataMap for &T {
    fn get_meta(&self, key: &str) -> Option<&str> {
        (**self).get_meta(key)
    }
}

/// A validation target paired with an external metadata source for stamp
/// lookup. When validating `Stamped<ArrowSchema, M>` or
/// `Stamped<RecordBatch, M>`, each `schema_seal.*` key is looked up in
/// `metadata` first and in the target's own schema metadata second,
/// the fallback that makes Parquet read-back work, where the reader
/// drops top-level Arrow metadata but the footer still carries the
/// stamp (see `TableSchema::seal_metadata`).
pub struct Stamped<'a, T: ?Sized, M> {
    pub inner: &'a T,
    pub metadata: M,
}

impl TableSchema {
    /// The `schema_seal.*` stamp as `(key, value)` pairs, for external
    /// containers that cannot carry Arrow schema metadata: pass these
    /// to `WriterProperties::set_key_value_metadata` (or the `parquet`
    /// feature's `seal_writer_properties`) so the stamp survives in the
    /// Parquet footer next to the embedded `ARROW:schema`.
    pub fn seal_metadata(&self) -> [(&'static str, String); 3] {
        [
            (META_SCHEMA_SEAL_ID, self.id.clone()),
            (META_SCHEMA_SEAL_VERSION, self.version.clone()),
            (META_SCHEMA_SEAL_FINGERPRINT, self.fingerprint_hex()),
        ]
    }
}

/// Top-level Arrow schema metadata key: locked schema `id`. Stamped by
/// [`to_sealed_arrow_schema`], checked by the validator stamp policy, and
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
        LogicalType::Map { value, nullable } => {
            // Keys are always `Utf8` and required; the entries `value`
            // field carries the map's `nullable` flag. `keys_sorted` is
            // `false`: JSON object key order is data, not a contract, so
            // producers must not be forced to sort entries. Depth counts
            // like tables so unvalidated inputs can't recurse past
            // [`MAX_NESTING_DEPTH`].
            let map_depth = depth + 1;
            if map_depth > MAX_NESTING_DEPTH {
                return Err(SealError::BadType(format!(
                    "nested map depth {map_depth} exceeds max {MAX_NESTING_DEPTH}"
                )));
            }
            let inner = to_arrow_type_depth(value, custom, map_depth)?;
            let entries = DataType::Struct(
                vec![
                    Field::new("key", DataType::Utf8, false),
                    Field::new("value", inner, *nullable),
                ]
                .into(),
            );
            Ok(DataType::Map(
                Arc::new(Field::new("entries", entries, false)),
                false,
            ))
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
    attach_descriptions_and_stamp(spec, derived)
}

/// Positional description attach + seal stamp over an already-derived
/// schema. Split out so the mismatch guards below are unit-testable with
/// a hand-built `derived` schema (the production converter derives from
/// the same spec, so the guards can never fire through it).
fn attach_descriptions_and_stamp(
    spec: &TableSchema,
    derived: ArrowSchema,
) -> Result<ArrowSchema, SealError> {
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

fn check_field<M: CustomTypeMapper>(
    column: &ColumnSpec,
    actual: &Field,
    mapper: &M,
    mode: ValidationMode,
) -> Result<(), ValidationFailure> {
    // Over-depth/unmappable specs fail inside the structural walk
    // below (container-arm depth guards; scalar conversion errors).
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
    check_logical_dtype(
        &column.name,
        &column.logical_type,
        actual.data_type(),
        mode,
        mapper,
        0,
    )
}

fn dtype_mismatch<M: CustomTypeMapper>(
    path: &str,
    lt: &LogicalType,
    actual: &DataType,
    mapper: &M,
) -> ValidationFailure {
    match to_arrow_type_with_custom(lt, |name, params| mapper.map_custom(name, params)) {
        Ok(expected) => validation_failure(
            path.to_string(),
            format!("column `{path}` expected {expected:?}, got {actual:?}"),
        ),
        Err(e) => validation_failure(path.to_string(), e.to_string()),
    }
}

/// Structural `LogicalType` → `DataType` matcher shared by schema
/// validation and batch building. Scalars compare by exact derived
/// `DataType` (mapper-aware). Containers recurse:
///
/// * `Table` → `Struct`: strict mode requires the exact field list
///   (names, order, nullability); open mode tolerates extra fields
///   and missing nullable fields (survivors keep relative order),
///   mirroring JSON open validation and the top-level open rules.
/// * `List` → `List`: the element field must be named `element` and
///   non-nullable (element nullability is not modeled).
/// * `Map` → `Map`: `keys_sorted` is ignored (key order is data, not
///   a contract, and sorted producers are valid); the entries field
///   must be non-nullable and named `entries`/`key_value` over a
///   2-field struct whose fields are positional — `key`/`keys`
///   (`Utf8`, non-nullable) then `value`/`values` (nullability equal
///   to the map's `nullable` flag) — recursing into the value type.
///   Standard Arrow builders and Parquet readers without embedded
///   `ARROW:schema` metadata use those alternate names, so exact
///   `DataType` equality would reject valid producer output.
///
/// Field metadata is ignored (advisory descriptions).
pub(crate) fn check_logical_dtype<M: CustomTypeMapper>(
    path: &str,
    lt: &LogicalType,
    actual: &DataType,
    mode: ValidationMode,
    mapper: &M,
    depth: usize,
) -> Result<(), ValidationFailure> {
    // The depth bound is enforced on container entry (below), so a
    // 17th container fails immediately even when it has no children
    // to recurse into (e.g. an empty `Table` against an empty struct).
    let depth_err = |d: usize| {
        validation_failure(
            path.to_string(),
            format!("nesting depth {d} exceeds max {MAX_NESTING_DEPTH}"),
        )
    };
    match lt {
        LogicalType::Table { fields } => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err(depth_err(depth + 1));
            }
            let DataType::Struct(actual_fields) = actual else {
                return Err(dtype_mismatch(path, lt, actual, mapper));
            };
            match mode {
                ValidationMode::Strict => {
                    if actual_fields.len() != fields.len() {
                        return Err(dtype_mismatch(path, lt, actual, mapper));
                    }
                    for (field, actual_field) in fields.iter().zip(actual_fields.iter()) {
                        let fp = format!("{path}.{}", field.name);
                        if actual_field.name() != &field.name {
                            return Err(validation_failure(
                                fp.clone(),
                                format!(
                                    "column `{fp}` expected field `{}`, got `{}`",
                                    field.name,
                                    actual_field.name()
                                ),
                            ));
                        }
                        if actual_field.is_nullable() != field.nullable {
                            return Err(validation_failure(
                                fp.clone(),
                                format!(
                                    "column `{fp}` nullability mismatch (expected field nullable={}, got {})",
                                    field.nullable,
                                    actual_field.is_nullable()
                                ),
                            ));
                        }
                        check_logical_dtype(
                            &fp,
                            &field.logical_type,
                            actual_field.data_type(),
                            mode,
                            mapper,
                            depth + 1,
                        )?;
                    }
                }
                ValidationMode::Open => {
                    let mut last_idx: Option<usize> = None;
                    for field in fields {
                        let fp = format!("{path}.{}", field.name);
                        let mut matches = actual_fields
                            .iter()
                            .enumerate()
                            .filter(|(_, f)| f.name() == &field.name);
                        let Some((idx, actual_field)) = matches.next() else {
                            if field.nullable {
                                continue;
                            }
                            return Err(validation_failure(
                                fp.clone(),
                                format!(
                                    "column `{fp}` expected field `{}` exactly once: not found",
                                    field.name
                                ),
                            ));
                        };
                        if matches.next().is_some() {
                            return Err(validation_failure(
                                fp.clone(),
                                format!(
                                    "column `{fp}` expected field `{}` exactly once: duplicate field",
                                    field.name
                                ),
                            ));
                        }
                        if actual_field.is_nullable() != field.nullable {
                            return Err(validation_failure(
                                fp.clone(),
                                format!(
                                    "column `{fp}` nullability mismatch (expected field nullable={}, got {})",
                                    field.nullable,
                                    actual_field.is_nullable()
                                ),
                            ));
                        }
                        if last_idx.is_some_and(|last| idx < last) {
                            return Err(validation_failure(
                                fp.clone(),
                                format!("column `{fp}` out of order"),
                            ));
                        }
                        last_idx = Some(idx);
                        check_logical_dtype(
                            &fp,
                            &field.logical_type,
                            actual_field.data_type(),
                            mode,
                            mapper,
                            depth + 1,
                        )?;
                    }
                }
            }
            Ok(())
        }
        LogicalType::List { element } => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err(depth_err(depth + 1));
            }
            let DataType::List(actual_field) = actual else {
                return Err(dtype_mismatch(path, lt, actual, mapper));
            };
            if actual_field.name() != "element" {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected list element field `element`, got `{}`",
                        actual_field.name()
                    ),
                ));
            }
            if actual_field.is_nullable() {
                return Err(validation_failure(
                    path.to_string(),
                    format!("column `{path}` list element must be non-nullable"),
                ));
            }
            check_logical_dtype(
                path,
                element,
                actual_field.data_type(),
                mode,
                mapper,
                depth + 1,
            )
        }
        LogicalType::Map { value, nullable } => {
            if depth + 1 > MAX_NESTING_DEPTH {
                return Err(depth_err(depth + 1));
            }
            let DataType::Map(entries_field, _keys_sorted) = actual else {
                return Err(dtype_mismatch(path, lt, actual, mapper));
            };
            if entries_field.is_nullable() {
                return Err(validation_failure(
                    path.to_string(),
                    format!("column `{path}` map entries field must be non-nullable"),
                ));
            }
            if !matches!(entries_field.name().as_str(), "entries" | "key_value") {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected map entries field `entries`, got `{}`",
                        entries_field.name()
                    ),
                ));
            }
            let DataType::Struct(entries) = entries_field.data_type() else {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected map entries struct with 2 fields (key, value), got {:?}",
                        entries_field.data_type()
                    ),
                ));
            };
            if entries.len() != 2 {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected map entries struct with 2 fields (key, value), got {} field(s)",
                        entries.len()
                    ),
                ));
            }
            let (key_field, value_field) = (&entries[0], &entries[1]);
            if !matches!(key_field.name().as_str(), "key" | "keys") {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected map key field `key`, got `{}`",
                        key_field.name()
                    ),
                ));
            }
            if key_field.is_nullable() {
                return Err(validation_failure(
                    path.to_string(),
                    format!("column `{path}` map key must be non-nullable"),
                ));
            }
            if key_field.data_type() != &DataType::Utf8 {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected map key Utf8, got {:?}",
                        key_field.data_type()
                    ),
                ));
            }
            if !matches!(value_field.name().as_str(), "value" | "values") {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` expected map value field `value`, got `{}`",
                        value_field.name()
                    ),
                ));
            }
            if value_field.is_nullable() != *nullable {
                return Err(validation_failure(
                    path.to_string(),
                    format!(
                        "column `{path}` map value nullability mismatch (expected {}, got {})",
                        nullable,
                        value_field.is_nullable()
                    ),
                ));
            }
            check_logical_dtype(
                path,
                value,
                value_field.data_type(),
                mode,
                mapper,
                depth + 1,
            )
        }
        _ => {
            if depth > MAX_NESTING_DEPTH {
                return Err(depth_err(depth));
            }
            let expected =
                to_arrow_type_with_custom(lt, |name, params| mapper.map_custom(name, params))
                    .map_err(|e| validation_failure(path.to_string(), e.to_string()))?;
            if actual == &expected {
                Ok(())
            } else {
                Err(validation_failure(
                    path.to_string(),
                    format!("column `{path}` expected {expected:?}, got {actual:?}"),
                ))
            }
        }
    }
}

/// Schema walker behind `Validate<ArrowSchema>` / `Validate<Stamped<..>>`
/// and batch assembly. `stamp_lookup` resolves each `schema_seal.*` key
/// (external metadata first, schema metadata second; see [`Stamped`]).
pub(crate) fn validate_arrow_schema_inner<M: CustomTypeMapper>(
    spec: &TableSchema,
    fingerprint_hex: &str,
    mode: ValidationMode,
    stamp: StampPolicy,
    actual: &ArrowSchema,
    stamp_lookup: &dyn Fn(&str) -> Option<String>,
    mapper: &M,
) -> Result<(), ValidationFailure> {
    // Every caller is a `Validator` method, and construction already
    // rejected duplicate spec column names via `crate::validate_schema`
    // (a duplicated name would otherwise resolve the same actual field
    // twice in the by-name branches). Assert that invariant in debug
    // builds only: no per-call allocation on the hot path.
    debug_assert!(
        spec.columns
            .iter()
            .enumerate()
            .all(|(i, column)| spec.columns[..i]
                .iter()
                .all(|prev| prev.name != column.name)),
        "duplicate spec column names must fail Validator construction"
    );
    match mode {
        ValidationMode::Strict => {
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
                for (i, (actual_field, column)) in
                    actual.fields().iter().zip(&spec.columns).enumerate()
                {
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
                    check_field(column, actual_field, mapper, mode)?;
                }
            } else {
                for column in &spec.columns {
                    // `field_with_name` returns the first match only, which
                    // would leave a duplicate occurrence unchecked.
                    let mut matches = actual.fields().iter().filter(|f| f.name() == &column.name);
                    let Some(actual_field) = matches.next() else {
                        return Err(validation_failure(
                            column.name.clone(),
                            format!("expected field `{}` exactly once: not found", column.name),
                        ));
                    };
                    if matches.next().is_some() {
                        return Err(validation_failure(
                            column.name.clone(),
                            format!(
                                "expected field `{}` exactly once: duplicate field",
                                column.name
                            ),
                        ));
                    }
                    check_field(column, actual_field, mapper, mode)?;
                }
            }
        }
        ValidationMode::Open => {
            // Reader semantics: extra columns are ignored and missing
            // nullable columns are tolerated; missing non-nullable
            // columns still fail. When order is significant, surviving
            // columns must keep their relative spec order.
            let mut last_idx: Option<usize> = None;
            for column in &spec.columns {
                // Collect every occurrence: `field_with_name` returns the
                // first match only, so a second field with the same name
                // (even of a different type, or with nulls in a batch)
                // would otherwise escape type/nullability/null checks.
                let mut matches = actual
                    .fields()
                    .iter()
                    .enumerate()
                    .filter(|(_, f)| f.name() == &column.name);
                let Some((idx, actual_field)) = matches.next() else {
                    if column.nullable {
                        continue;
                    }
                    return Err(validation_failure(
                        column.name.clone(),
                        format!("expected field `{}` exactly once: not found", column.name),
                    ));
                };
                if matches.next().is_some() {
                    return Err(validation_failure(
                        column.name.clone(),
                        format!(
                            "expected field `{}` exactly once: duplicate field",
                            column.name
                        ),
                    ));
                }
                check_field(column, actual_field, mapper, mode)?;
                if spec.order_significant {
                    if last_idx.is_some_and(|last| idx < last) {
                        return Err(validation_failure(
                            column.name.clone(),
                            format!("column `{}` out of order", column.name),
                        ));
                    }
                    last_idx = Some(idx);
                }
            }
        }
    }
    match stamp {
        StampPolicy::Ignore => {}
        StampPolicy::Required | StampPolicy::Optional => {
            // Resolve all three keys up front: `Optional` is all-or-none,
            // so a partially stamped artifact (e.g. `id`/`version`
            // present, `fingerprint` stripped) fails instead of passing
            // on the keys that happen to be present.
            let entries = [
                (META_SCHEMA_SEAL_ID, spec.id.as_str()),
                (META_SCHEMA_SEAL_VERSION, spec.version.as_str()),
                (META_SCHEMA_SEAL_FINGERPRINT, fingerprint_hex),
            ];
            let found: [Option<String>; 3] = [
                stamp_lookup(entries[0].0),
                stamp_lookup(entries[1].0),
                stamp_lookup(entries[2].0),
            ];
            if stamp == StampPolicy::Optional && found.iter().all(Option::is_none) {
                return Ok(());
            }
            for ((key, expected), found) in entries.into_iter().zip(found) {
                if found.as_deref() != Some(expected) {
                    return Err(validation_failure(
                        key,
                        format!("missing or mismatched seal (expected {expected})"),
                    ));
                }
            }
        }
    }
    Ok(())
}

impl<M: CustomTypeMapper> Validate<ArrowSchema> for Validator<'_, M> {
    fn validate(&self, target: &ArrowSchema) -> Result<(), ValidationFailure> {
        let lookup = |key: &str| target.metadata().get(key).cloned();
        validate_arrow_schema_inner(
            self.spec(),
            self.fingerprint_hex(),
            self.mode(),
            self.stamp_policy(),
            target,
            &lookup,
            self.mapper(),
        )
    }
}

impl<M: CustomTypeMapper, S: MetadataMap> Validate<Stamped<'_, ArrowSchema, S>>
    for Validator<'_, M>
{
    fn validate(&self, target: &Stamped<'_, ArrowSchema, S>) -> Result<(), ValidationFailure> {
        let schema = target.inner;
        let lookup = |key: &str| {
            target
                .metadata
                .get_meta(key)
                .map(str::to_owned)
                .or_else(|| schema.metadata().get(key).cloned())
        };
        validate_arrow_schema_inner(
            self.spec(),
            self.fingerprint_hex(),
            self.mode(),
            self.stamp_policy(),
            schema,
            &lookup,
            self.mapper(),
        )
    }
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
    fn map_maps_to_arrow_map_with_utf8_keys() {
        match to_arrow_type(&LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::UInt64),
        })
        .unwrap()
        {
            DataType::Map(field, keys_sorted) => {
                assert!(!keys_sorted, "map keys are data, not sorted contract");
                assert_eq!(field.name(), "entries");
                assert!(!field.is_nullable());
                match field.data_type() {
                    DataType::Struct(entries) => {
                        assert_eq!(entries.len(), 2);
                        assert_eq!(entries[0].name(), "key");
                        assert_eq!(entries[0].data_type(), &DataType::Utf8);
                        assert!(!entries[0].is_nullable());
                        assert_eq!(entries[1].name(), "value");
                        assert_eq!(entries[1].data_type(), &DataType::UInt64);
                        assert!(!entries[1].is_nullable());
                    }
                    other => panic!("expected entries Struct, got {other:?}"),
                }
            }
            other => panic!("expected Map, got {other:?}"),
        }
        // Nested maps recurse with the same key shape.
        match to_arrow_type(&LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Map {
                nullable: false,
                value: Box::new(LogicalType::Utf8),
            }),
        })
        .unwrap()
        {
            DataType::Map(field, _) => match field.data_type() {
                DataType::Struct(entries) => {
                    assert!(matches!(entries[1].data_type(), DataType::Map(_, _)));
                }
                other => panic!("expected entries Struct, got {other:?}"),
            },
            other => panic!("expected Map, got {other:?}"),
        }
        // Optional values ride on the entries `value` field only.
        match to_arrow_type(&LogicalType::Map {
            value: Box::new(LogicalType::UInt64),
            nullable: true,
        })
        .unwrap()
        {
            DataType::Map(field, _) => match field.data_type() {
                DataType::Struct(entries) => {
                    assert!(!entries[0].is_nullable(), "keys stay required");
                    assert!(entries[1].is_nullable(), "optional values");
                }
                other => panic!("expected entries Struct, got {other:?}"),
            },
            other => panic!("expected Map, got {other:?}"),
        }
        // Over-depth maps error instead of recursing.
        let mut deep = LogicalType::Utf8;
        for _ in 0..=MAX_NESTING_DEPTH {
            deep = LogicalType::Map {
                nullable: false,
                value: Box::new(deep),
            };
        }
        let err = to_arrow_type(&deep).unwrap_err();
        assert!(err.to_string().contains("nested map depth"), "{err}");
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

    fn validate_arrow_schema(
        spec: &TableSchema,
        schema: &ArrowSchema,
    ) -> Result<(), ValidationFailure> {
        crate::Validator::strict(spec)
            .expect("valid spec")
            .validate(schema)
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

        let mut meta = sealed.metadata().clone();
        meta.insert(META_SCHEMA_SEAL_FINGERPRINT.to_string(), "00".to_string());
        let wrong_fp = ArrowSchema::new_with_metadata(cloned_fields(&sealed), meta);
        let err = validate_arrow_schema(&spec, &wrong_fp).unwrap_err();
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
        let err = crate::Validator::strict(&spec)
            .expect_err("duplicate spec names must fail Validator construction");
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(err.to_string().contains("`a`"), "{err}");
    }
    #[test]
    fn open_mode_allows_extra_and_missing_nullable_but_not_missing_required() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        let open = crate::Validator::open(&spec).unwrap();

        // Extra column tolerated; relative order of survivors preserved.
        let mut fields = cloned_fields(&sealed);
        fields.push(Field::new("future", DataType::Utf8, true));
        open.validate(&rebuild(&sealed, fields)).unwrap();

        // Missing nullable `cik` tolerated.
        let mut fields = cloned_fields(&sealed);
        fields.remove(1);
        open.validate(&rebuild(&sealed, fields)).unwrap();

        // Missing non-nullable `ticker` still fails.
        let mut fields = cloned_fields(&sealed);
        fields.remove(0);
        let err = open.validate(&rebuild(&sealed, fields)).unwrap_err();
        assert!(err.to_string().contains("ticker"), "{err}");

        // Order-significant reorder still fails in open mode.
        let mut fields = cloned_fields(&sealed);
        fields.swap(0, 2);
        assert!(open.validate(&rebuild(&sealed, fields)).is_err());
    }

    #[test]
    fn open_mode_rejects_duplicate_actual_fields() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        let open = crate::Validator::open(&spec).unwrap();

        // Duplicate of the non-nullable `ticker`, with a conflicting
        // type on the second occurrence: must fail, not validate only
        // the first match.
        let mut fields = cloned_fields(&sealed);
        fields.push(Field::new("ticker", DataType::Int64, false));
        let err = open.validate(&rebuild(&sealed, fields)).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(err.to_string().contains("ticker"), "{err}");

        // Duplicate of the nullable `cik` also fails: nullable only
        // tolerates absence, never ambiguity.
        let mut fields = cloned_fields(&sealed);
        fields.push(Field::new("cik", DataType::Int64, true));
        let err = open.validate(&rebuild(&sealed, fields)).unwrap_err();
        assert!(err.to_string().contains("duplicate"), "{err}");
        assert!(err.to_string().contains("cik"), "{err}");
    }

    #[test]
    fn stamp_policies_optional_and_ignore() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        let bare = ArrowSchema::new(cloned_fields(&sealed));

        // Required (default) rejects the unstamped schema.
        assert!(validate_arrow_schema(&spec, &bare).is_err());
        // Optional allows absent stamp but rejects a mismatched one.
        let optional = crate::Validator::strict(&spec)
            .unwrap()
            .with_stamp(crate::StampPolicy::Optional);
        optional.validate(&bare).unwrap();
        // A fully stamped schema passes Optional too.
        optional.validate(&sealed).unwrap();
        let mut meta = sealed.metadata().clone();
        meta.insert(META_SCHEMA_SEAL_VERSION.to_string(), "999".to_string());
        let wrong = ArrowSchema::new_with_metadata(cloned_fields(&sealed), meta);
        assert!(optional.validate(&wrong).is_err());
        // All-or-none: `id` + `version` present (and correct) with
        // `fingerprint` stripped must fail, on the fingerprint key.
        let mut partial_meta = std::collections::HashMap::new();
        partial_meta.insert(META_SCHEMA_SEAL_ID.to_string(), spec.id.clone());
        partial_meta.insert(META_SCHEMA_SEAL_VERSION.to_string(), spec.version.clone());
        let partial = ArrowSchema::new_with_metadata(cloned_fields(&sealed), partial_meta);
        let err = optional.validate(&partial).unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
        // Ignore skips the stamp entirely.
        let ignore = crate::Validator::strict(&spec)
            .unwrap()
            .with_stamp(crate::StampPolicy::Ignore);
        ignore.validate(&bare).unwrap();
        ignore.validate(&wrong).unwrap();
    }

    #[test]
    fn stamped_falls_back_to_schema_metadata_per_key() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        let bare = ArrowSchema::new(cloned_fields(&sealed));
        let strict = crate::Validator::strict(&spec).unwrap();

        // Stamp supplied externally (the Parquet footer shape): the
        // unstamped inner schema validates through Stamped.
        let pairs = spec.seal_metadata();
        let stamped = Stamped {
            inner: &bare,
            metadata: pairs.as_slice(),
        };
        strict.validate(&stamped).unwrap();

        // External metadata wins over a conflicting schema stamp...
        let mut meta = sealed.metadata().clone();
        meta.insert(META_SCHEMA_SEAL_VERSION.to_string(), "999".to_string());
        let wrong = ArrowSchema::new_with_metadata(cloned_fields(&sealed), meta);
        let stamped = Stamped {
            inner: &wrong,
            metadata: pairs.as_slice(),
        };
        strict.validate(&stamped).unwrap();
        // ...and a wrong external value fails even with a correct schema.
        let bad: [(&str, Option<&str>); 1] = [(META_SCHEMA_SEAL_FINGERPRINT, Some("00"))];
        let stamped = Stamped {
            inner: &sealed,
            metadata: bad.as_slice(),
        };
        let err = strict.validate(&stamped).unwrap_err();
        assert!(err.to_string().contains("schema_seal.fingerprint"), "{err}");
    }

    #[test]
    fn custom_mapper_flows_through_validation() {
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
        // Derived with the same closure mapper the validator carries.
        let mapper = |name: &str, _params: &BTreeMap<String, String>| {
            (name == "cik").then_some(DataType::Int64)
        };
        let schema = to_sealed_arrow_schema_with_custom(&spec, mapper).unwrap();
        // Default validator rejects the Int64 custom storage...
        assert!(validate_arrow_schema(&spec, &schema).is_err());
        // ...the mapper-carrying validator accepts it.
        let validator = crate::Validator::strict(&spec)
            .unwrap()
            .with_custom_mapper(mapper);
        validator.validate(&schema).unwrap();
    }

    #[test]
    fn seal_metadata_round_trips_the_stamp() {
        let spec = seal_spec(true);
        let sealed = to_sealed_arrow_schema(&spec).unwrap();
        let pairs = spec.seal_metadata();
        assert_eq!(pairs.len(), 3);
        for (key, value) in &pairs {
            assert_eq!(
                sealed.metadata().get(key).map(String::as_str),
                Some(value.as_str()),
                "{key}"
            );
        }
        assert_eq!(pairs[0].0, META_SCHEMA_SEAL_ID);
        assert_eq!(pairs[1].0, META_SCHEMA_SEAL_VERSION);
        assert_eq!(pairs[2].0, META_SCHEMA_SEAL_FINGERPRINT);
    }

    #[test]
    fn sealed_attach_guards_reject_mismatched_derived_schemas() {
        // The production converter derives from the same spec, so these
        // guards can only fire on a mismatched hand-built schema; the
        // helper is exercised directly to prove it refuses instead of
        // silently misattaching descriptions.
        let spec = seal_spec(true);
        let too_few = ArrowSchema::new(vec![Field::new("cik", DataType::Utf8, true)]);
        let err = attach_descriptions_and_stamp(&spec, too_few).unwrap_err();
        assert!(err.to_string().contains("changed field count"), "{err}");
        let renamed = ArrowSchema::new(vec![
            Field::new("other", DataType::Utf8, false),
            Field::new("cik", DataType::Utf8, true),
            Field::new("adequate", DataType::Boolean, false),
        ]);
        let err = attach_descriptions_and_stamp(&spec, renamed).unwrap_err();
        assert!(err.to_string().contains("reordered fields"), "{err}");
    }

    #[test]
    fn check_logical_dtype_rejects_seventeenth_container_even_when_empty() {
        // Unreachable through `Validator` (construction rejects over-deep
        // specs), so call the structural matcher directly: a 17th-level
        // empty `Table` must fail on the container-entry depth guard,
        // not slip through zero loop iterations against an empty struct.
        let mut lt = LogicalType::Table { fields: vec![] };
        let mut dt = DataType::Struct(arrow_schema::Fields::empty());
        for _ in 0..crate::MAX_NESTING_DEPTH {
            lt = LogicalType::List {
                element: Box::new(lt),
            };
            dt = DataType::List(Arc::new(Field::new("element", dt, false)));
        }
        let err = check_logical_dtype(
            "deep",
            &lt,
            &dt,
            ValidationMode::Strict,
            &crate::DefaultMapper,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");

        // The same bound per container kind, in the crate's 1-based
        // depth numbering (outermost container = depth 1; see
        // `MAX_NESTING_DEPTH`): 16 nested containers are accepted
        // at every entry point, and the 17th fails its own entry
        // guard (`depth + 1 > MAX_NESTING_DEPTH` on the 0-based
        // enclosing count) — for `List` and `Map` innermost alike.
        // A scalar entered past the bound fails on the scalar
        // guard. Same direct-call rationale as above.
        let mut lt_list = LogicalType::Utf8;
        let mut dt_list = DataType::Utf8;
        for _ in 0..=crate::MAX_NESTING_DEPTH {
            lt_list = LogicalType::List {
                element: Box::new(lt_list),
            };
            dt_list = DataType::List(Arc::new(Field::new("element", dt_list, false)));
        }
        let err = check_logical_dtype(
            "deep",
            &lt_list,
            &dt_list,
            ValidationMode::Strict,
            &crate::DefaultMapper,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");

        // `Map` innermost (wrapped by 16 lists), so the map itself
        // is the 17th container and must hit the `Map` entry guard.
        let mut lt_map = LogicalType::Map {
            nullable: false,
            value: Box::new(LogicalType::Utf8),
        };
        let mut dt_map = DataType::Map(
            Arc::new(Field::new(
                "entries",
                DataType::Struct(arrow_schema::Fields::from(vec![
                    Field::new("key", DataType::Utf8, false),
                    Field::new("value", DataType::Utf8, false),
                ])),
                false,
            )),
            false,
        );
        for _ in 0..crate::MAX_NESTING_DEPTH {
            lt_map = LogicalType::List {
                element: Box::new(lt_map),
            };
            dt_map = DataType::List(Arc::new(Field::new("element", dt_map, false)));
        }
        let err = check_logical_dtype(
            "deep",
            &lt_map,
            &dt_map,
            ValidationMode::Strict,
            &crate::DefaultMapper,
            0,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");

        let err = check_logical_dtype(
            "deep",
            &LogicalType::Utf8,
            &DataType::Utf8,
            ValidationMode::Strict,
            &crate::DefaultMapper,
            crate::MAX_NESTING_DEPTH + 1,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");
    }
}
