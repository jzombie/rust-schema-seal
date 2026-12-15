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

use std::collections::BTreeMap;
use std::sync::Arc;

use arrow_schema::{DataType, Field, IntervalUnit, Schema as ArrowSchema, TimeUnit};

use crate::{ColumnSpec, LogicalType, SealError, TableSchema, MAX_NESTING_DEPTH};

/// Shared unsized mapper behind the generic `*_with_custom` public boundary.
/// Kept private: public functions take `impl Fn(...)` so callers pass plain
/// closures, and coerce to `&dyn Fn(...)` only inside the recursive helpers
/// (avoiding recursive monomorphization).
type CustomMapper<'a> = dyn Fn(&str, &BTreeMap<String, String>) -> Option<DataType> + 'a;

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
}
