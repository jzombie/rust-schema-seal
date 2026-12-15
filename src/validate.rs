//! Runtime value validation: check a `serde_json::Value` against a [`TableSchema`].
//!
//! This is the read/write-path counterpart to [`diff`]/[`require_backward_compatible`]:
//! those gate *schema evolution*, this gates *data* — every non-nullable
//! column present, JSON types matching [`LogicalType`], nested `Table`s
//! recursed. Extra object fields are allowed (forward-compatible readers
//! ignore what they don't know); missing non-nullable fields and type
//! mismatches fail.
//!
//! Representation rules (JSON has no dates, bytes, or decimals):
//! - integer widths are range-checked (`as_i64`/`as_u64` plus bounds),
//! - floats accept any JSON number,
//! - `Utf8`/`LargeUtf8`/`Binary`/`LargeBinary` accept JSON strings
//!   (bytes travel base64-encoded; validation checks the carrier, not the payload),
//! - dates/times/timestamps/durations/intervals accept strings or numbers
//!   (ISO-8601 text or epoch numerics — the lockfile pins the logical type,
//!   not the wire representation),
//! - `Decimal128`/`Decimal256` accept strings or numbers,
//! - `Custom` accepts strings (the documented default physical storage),
//! - `Table` requires a JSON object and recurses into its fields,
//! - `List { element }` requires a JSON array and validates every element
//!   against `element` (null elements are rejected; nullability is a
//!   column-level property, not an element-level one).
//!
//! Recursion depth is capped at [`MAX_NESTING_DEPTH`]: `List` and `Table`
//! levels each count as one unit, matching the seal-time validation bound,
//! so validated values can never nest deeper than a sealed lockfile.
//!
//! [`TableSchema`]: crate::TableSchema
//! [`MAX_NESTING_DEPTH`]: crate::MAX_NESTING_DEPTH
//! [`diff`]: crate::diff
//! [`require_backward_compatible`]: crate::require_backward_compatible

use crate::{ColumnSpec, LogicalType, TableSchema};

/// One validation failure: dot-separated `path` plus human `message`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationFailure {
    pub path: String,
    pub message: String,
}

impl std::fmt::Display for ValidationFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.path, self.message)
    }
}

impl std::error::Error for ValidationFailure {}

/// Validate a runtime JSON value against a spec.
pub fn validate_json_against_schema(
    spec: &TableSchema,
    value: &serde_json::Value,
) -> Result<(), ValidationFailure> {
    let obj = value.as_object().ok_or_else(|| ValidationFailure {
        path: spec.id.clone(),
        message: "top level must be a JSON object".into(),
    })?;
    for col in &spec.columns {
        // Schema-depth gate runs once per top-level column over the type
        // alone (iterative, capped): over-deep schemas fail even when the
        // value (`[]`, omitted nullable fields) would never recurse there.
        // Call the `_depth` worker directly: `validate_column` would repeat
        // the same schema walk.
        check_schema_depth(&format!("{}.{}", spec.id, col.name), &col.logical_type)?;
        validate_column_depth(&spec.id, col, obj.get(&col.name), 0)?;
    }
    Ok(())
}

/// Nullability preamble + dispatch shared by top-level and nested columns.
pub fn validate_column(
    spec_id: &str,
    col: &ColumnSpec,
    slot: Option<&serde_json::Value>,
) -> Result<(), ValidationFailure> {
    let ctx = format!("{spec_id}.{}", col.name);
    check_schema_depth(&ctx, &col.logical_type)?;
    validate_column_depth(spec_id, col, slot, 0)
}

fn validate_column_depth(
    spec_id: &str,
    col: &ColumnSpec,
    slot: Option<&serde_json::Value>,
    depth: usize,
) -> Result<(), ValidationFailure> {
    let ctx = format!("{spec_id}.{}", col.name);
    let Some(v) = slot else {
        if col.nullable {
            return Ok(());
        }
        return Err(ValidationFailure {
            path: ctx,
            message: "missing non-nullable field".into(),
        });
    };
    if v.is_null() {
        if col.nullable {
            return Ok(());
        }
        return Err(ValidationFailure {
            path: ctx,
            message: "null for non-nullable field".into(),
        });
    }
    validate_logical_type_depth(&ctx, &col.logical_type, v, depth)
}

/// JSON-type check for one scalar or nested table value.
/// Non-null; nullability is handled by [`validate_column`].
pub fn validate_logical_type(
    ctx: &str,
    lt: &LogicalType,
    v: &serde_json::Value,
) -> Result<(), ValidationFailure> {
    check_schema_depth(ctx, lt)?;
    validate_logical_type_depth(ctx, lt, v, 0)
}

/// Iterative schema-depth gate: heap-stack walk over `List`/`Table`
/// layers, zero recursive frames. Returns `Err` the moment nesting
/// exceeds [`MAX_NESTING_DEPTH`](crate::MAX_NESTING_DEPTH), so a 50,000-deep
/// adversarial schema fails in bounded steps instead of overflowing the
/// thread stack. Runs once per public entry point over the type alone —
/// never per value node or array element — keeping depth validation
/// O(schema) instead of O(data x schema).
fn check_schema_depth(ctx: &str, lt: &LogicalType) -> Result<(), ValidationFailure> {
    let mut stack: Vec<(&LogicalType, usize)> = vec![(lt, 0)];
    while let Some((node, depth)) = stack.pop() {
        match node {
            LogicalType::List { element } => {
                let next = depth + 1;
                if next > crate::MAX_NESTING_DEPTH {
                    return Err(ValidationFailure {
                        path: ctx.into(),
                        message: format!(
                            "nesting depth {next} exceeds max {}",
                            crate::MAX_NESTING_DEPTH
                        ),
                    });
                }
                stack.push((element, next));
            }
            LogicalType::Table { fields } => {
                let next = depth + 1;
                if next > crate::MAX_NESTING_DEPTH {
                    return Err(ValidationFailure {
                        path: ctx.into(),
                        message: format!(
                            "nesting depth {next} exceeds max {}",
                            crate::MAX_NESTING_DEPTH
                        ),
                    });
                }
                for f in fields {
                    stack.push((&f.logical_type, next));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_logical_type_depth(
    ctx: &str,
    lt: &LogicalType,
    v: &serde_json::Value,
    depth: usize,
) -> Result<(), ValidationFailure> {
    if depth > crate::MAX_NESTING_DEPTH {
        return Err(ValidationFailure {
            path: ctx.into(),
            message: format!(
                "nesting depth {depth} exceeds max {}",
                crate::MAX_NESTING_DEPTH
            ),
        });
    }
    let err = |message: &str| ValidationFailure {
        path: ctx.into(),
        message: message.into(),
    };
    let ranged_int = |v: &serde_json::Value, min: i128, max: i128, label: &str| {
        let n = v.as_i64().ok_or_else(|| err(label))? as i128;
        if (min..=max).contains(&n) {
            Ok(())
        } else {
            Err(err(label))
        }
    };
    let ranged_uint = |v: &serde_json::Value, max: u128, label: &str| {
        let n = v.as_u64().ok_or_else(|| err(label))? as u128;
        if n <= max {
            Ok(())
        } else {
            Err(err(label))
        }
    };
    match lt {
        LogicalType::Null => {
            if v.is_null() {
                Ok(())
            } else {
                Err(err("expected null"))
            }
        }
        LogicalType::Boolean => {
            if v.is_boolean() {
                Ok(())
            } else {
                Err(err("expected boolean"))
            }
        }
        LogicalType::Int8 => ranged_int(v, i8::MIN as i128, i8::MAX as i128, "expected int8"),
        LogicalType::Int16 => ranged_int(v, i16::MIN as i128, i16::MAX as i128, "expected int16"),
        LogicalType::Int32 => ranged_int(v, i32::MIN as i128, i32::MAX as i128, "expected int32"),
        LogicalType::Int64 => {
            if v.as_i64().is_some() {
                Ok(())
            } else {
                Err(err("expected JSON integer"))
            }
        }
        LogicalType::UInt8 => ranged_uint(v, u8::MAX as u128, "expected uint8"),
        LogicalType::UInt16 => ranged_uint(v, u16::MAX as u128, "expected uint16"),
        LogicalType::UInt32 => ranged_uint(v, u32::MAX as u128, "expected uint32"),
        LogicalType::UInt64 => {
            if v.as_u64().is_some() {
                Ok(())
            } else {
                Err(err("expected JSON non-negative integer"))
            }
        }
        LogicalType::Float16 | LogicalType::Float32 | LogicalType::Float64 => {
            if v.is_number() {
                Ok(())
            } else {
                Err(err("expected JSON number"))
            }
        }
        LogicalType::Decimal128 { .. } | LogicalType::Decimal256 { .. } => {
            if v.is_string() || v.is_number() {
                Ok(())
            } else {
                Err(err("expected decimal as string or number"))
            }
        }
        LogicalType::Utf8
        | LogicalType::LargeUtf8
        | LogicalType::Binary
        | LogicalType::LargeBinary => {
            if v.is_string() {
                Ok(())
            } else {
                Err(err("expected string"))
            }
        }
        // JSON has no temporal type: accept ISO-8601 text or epoch numerics.
        LogicalType::Date32
        | LogicalType::Date64
        | LogicalType::Time32Seconds
        | LogicalType::Time32Millis
        | LogicalType::Time64Micros
        | LogicalType::Time64Nanos
        | LogicalType::TimestampSecondsUtc
        | LogicalType::TimestampMillisUtc
        | LogicalType::TimestampMicrosUtc
        | LogicalType::TimestampNanosUtc
        | LogicalType::DurationSeconds
        | LogicalType::DurationMillis
        | LogicalType::DurationMicros
        | LogicalType::DurationNanos
        | LogicalType::IntervalYearMonth
        | LogicalType::IntervalDayTime
        | LogicalType::IntervalMonthDayNano => {
            if v.is_string() || v.is_number() {
                Ok(())
            } else {
                Err(err("expected string or number"))
            }
        }
        // Domain scalar, Utf8 physical storage by default.
        LogicalType::Custom { .. } => {
            if v.is_string() {
                Ok(())
            } else {
                Err(err("expected string"))
            }
        }
        LogicalType::List { element } => {
            let next_depth = depth + 1;
            if next_depth > crate::MAX_NESTING_DEPTH {
                return Err(ValidationFailure {
                    path: ctx.into(),
                    message: format!(
                        "nesting depth {next_depth} exceeds max {}",
                        crate::MAX_NESTING_DEPTH
                    ),
                });
            }
            let arr = v
                .as_array()
                .ok_or_else(|| err("expected JSON array (list)"))?;
            for (i, item) in arr.iter().enumerate() {
                if item.is_null() {
                    return Err(ValidationFailure {
                        path: format!("{ctx}[{i}]"),
                        message: "null list element".into(),
                    });
                }
                validate_logical_type_depth(&format!("{ctx}[{i}]"), element, item, next_depth)?;
            }
            Ok(())
        }
        LogicalType::Table { fields } => {
            let next_depth = depth + 1;
            if next_depth > crate::MAX_NESTING_DEPTH {
                return Err(ValidationFailure {
                    path: ctx.into(),
                    message: format!(
                        "nesting depth {next_depth} exceeds max {}",
                        crate::MAX_NESTING_DEPTH
                    ),
                });
            }
            let obj = v
                .as_object()
                .ok_or_else(|| err("expected JSON object (table)"))?;
            for f in fields {
                validate_column_depth(ctx, f, obj.get(&f.name), next_depth)?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ColumnSpec, TableSchema};
    use std::collections::BTreeMap;

    fn col(name: &str, lt: LogicalType, nullable: bool) -> ColumnSpec {
        ColumnSpec {
            name: name.into(),
            logical_type: lt,
            nullable,
            description: None,
            attrs: BTreeMap::new(),
        }
    }

    fn spec() -> TableSchema {
        TableSchema {
            id: "demo".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![
                col("id", LogicalType::Utf8, false),
                col("n", LogicalType::UInt64, false),
                col("flag", LogicalType::Boolean, true),
                col("small", LogicalType::Int8, false),
                ColumnSpec {
                    name: "sub".into(),
                    logical_type: LogicalType::Table {
                        fields: vec![col("x", LogicalType::Utf8, false)],
                    },
                    nullable: false,
                    description: None,
                    attrs: BTreeMap::new(),
                },
            ],
        }
    }

    #[test]
    fn valid_value_passes() {
        let v = serde_json::json!({
            "id": "a", "n": 3, "flag": true, "small": -5, "sub": {"x": "y"},
            "extra": "allowed"
        });
        validate_json_against_schema(&spec(), &v).unwrap();
    }

    #[test]
    fn missing_non_nullable_fails() {
        let mut v = serde_json::json!({"id": "a", "n": 3, "small": 1, "sub": {"x": "y"}});
        validate_json_against_schema(&spec(), &v).unwrap();
        v.as_object_mut().unwrap().remove("n");
        assert!(validate_json_against_schema(&spec(), &v).is_err());
    }

    #[test]
    fn nullable_missing_or_null_passes() {
        let mut v = serde_json::json!({"id": "a", "n": 3, "small": 1, "sub": {"x": "y"}});
        validate_json_against_schema(&spec(), &v).unwrap();
        v["flag"] = serde_json::Value::Null;
        validate_json_against_schema(&spec(), &v).unwrap();
    }

    #[test]
    fn type_mismatch_and_range_fail() {
        let base = || serde_json::json!({"id": "a", "n": 3, "small": 1, "sub": {"x": "y"}});
        let mut v = base();
        v["n"] = serde_json::json!("three");
        assert!(validate_json_against_schema(&spec(), &v).is_err());
        let mut v = base();
        v["small"] = serde_json::json!(1000);
        assert!(validate_json_against_schema(&spec(), &v).is_err());
        let mut v = base();
        v["sub"] = serde_json::json!({"x": 1});
        assert!(validate_json_against_schema(&spec(), &v).is_err());
    }

    #[test]
    fn nesting_beyond_max_depth_fails() {
        // 20 nested tables exceed MAX_NESTING_DEPTH, so validation must
        // fail instead of recursing without bound.
        let mut lt = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        for _ in 0..20 {
            lt = LogicalType::Table {
                fields: vec![ColumnSpec {
                    name: "n".into(),
                    logical_type: lt,
                    nullable: false,
                    description: None,
                    attrs: BTreeMap::new(),
                }],
            };
        }
        let spec = TableSchema {
            id: "d".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "c".into(),
                logical_type: lt,
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        let mut inner = serde_json::json!({});
        for _ in 0..20 {
            inner = serde_json::json!({"n": inner});
        }
        let v = serde_json::json!({"c": inner});
        let err = validate_json_against_schema(&spec, &v).expect_err("over-deep must fail");
        assert!(err.message.contains("exceeds max"), "{err}");
    }

    #[test]
    fn over_depth_empty_list_still_fails() {
        // Depth is enforced on container entry, so `[]` cannot smuggle a
        // depth-17 `List` past validation.
        let mut lt = LogicalType::Utf8;
        for _ in 0..crate::MAX_NESTING_DEPTH + 1 {
            lt = LogicalType::List {
                element: Box::new(lt),
            };
        }
        let spec = TableSchema {
            id: "d".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![col("c", lt, false)],
        };
        let err = validate_json_against_schema(&spec, &serde_json::json!({"c": []}))
            .expect_err("depth-17 empty list must fail");
        assert!(err.message.contains("exceeds max"), "{err}");
    }

    #[test]
    fn depth_guards_fire_on_forced_over_depth() {
        // Defense-in-depth: the `depth > MAX` entry guard and the
        // container-entry `next_depth` guards are unreachable through the
        // public API (the iterative gate fires first), so exercise them
        // directly with forced depths.
        let err = validate_logical_type_depth(
            "t",
            &LogicalType::Utf8,
            &serde_json::json!("x"),
            crate::MAX_NESTING_DEPTH + 1,
        )
        .expect_err("entry guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
        let list = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        let err = validate_logical_type_depth(
            "t",
            &list,
            &serde_json::json!([]),
            crate::MAX_NESTING_DEPTH,
        )
        .expect_err("list guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
        let table = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        let err = validate_logical_type_depth(
            "t",
            &table,
            &serde_json::json!({}),
            crate::MAX_NESTING_DEPTH,
        )
        .expect_err("table guard must fire");
        assert!(err.message.contains("exceeds max"), "{err}");
    }

    #[test]
    fn scalar_arms_accept_and_reject() {
        use serde_json::json;
        let cases: Vec<(LogicalType, serde_json::Value, serde_json::Value)> = vec![
            (LogicalType::Null, json!(null), json!("x")),
            (LogicalType::Boolean, json!(true), json!(1)),
            (LogicalType::Int8, json!(-128), json!(128)),
            (LogicalType::Int16, json!(-32768), json!(32768)),
            (
                LogicalType::Int32,
                json!(-2147483648i64),
                json!(2147483648i64),
            ),
            (LogicalType::Int64, json!(-5), json!("5")),
            (LogicalType::UInt8, json!(255), json!(256)),
            (LogicalType::UInt16, json!(65535), json!(65536)),
            (
                LogicalType::UInt32,
                json!(4294967295u64),
                json!(4294967296u64),
            ),
            (LogicalType::UInt64, json!(7), json!(-1)),
            (LogicalType::Float16, json!(1.5), json!("x")),
            (LogicalType::Float32, json!(1.5), json!(true)),
            (LogicalType::Float64, json!(1.5), json!(null)),
            (
                LogicalType::Decimal128 {
                    precision: 10,
                    scale: 2,
                },
                json!("10.5"),
                json!(true),
            ),
            (
                LogicalType::Decimal256 {
                    precision: 20,
                    scale: 2,
                },
                json!(10.5),
                json!(false),
            ),
            (LogicalType::Utf8, json!("a"), json!(1)),
            (LogicalType::LargeUtf8, json!("a"), json!(1)),
            (LogicalType::Binary, json!("a"), json!(1)),
            (LogicalType::LargeBinary, json!("a"), json!(1)),
            (LogicalType::Date32, json!("2026-01-01"), json!(false)),
            (LogicalType::Date64, json!(0), json!(false)),
            (LogicalType::Time32Seconds, json!(0), json!(false)),
            (LogicalType::Time32Millis, json!(0), json!(false)),
            (LogicalType::Time64Micros, json!(0), json!(false)),
            (LogicalType::Time64Nanos, json!(0), json!(false)),
            (
                LogicalType::TimestampSecondsUtc,
                json!("2026-01-01T00:00:00Z"),
                json!(false),
            ),
            (LogicalType::TimestampMillisUtc, json!(0), json!(false)),
            (LogicalType::TimestampMicrosUtc, json!(0), json!(false)),
            (LogicalType::TimestampNanosUtc, json!(0), json!(false)),
            (LogicalType::DurationSeconds, json!(0), json!(false)),
            (LogicalType::DurationMillis, json!(0), json!(false)),
            (LogicalType::DurationMicros, json!(0), json!(false)),
            (LogicalType::DurationNanos, json!(0), json!(false)),
            (LogicalType::IntervalYearMonth, json!(0), json!(false)),
            (LogicalType::IntervalDayTime, json!(0), json!(false)),
            (LogicalType::IntervalMonthDayNano, json!(0), json!(false)),
            (LogicalType::custom("tag"), json!("v"), json!(1)),
        ];
        for (lt, good, bad) in &cases {
            validate_logical_type("t", lt, good).expect("good value must pass");
            assert!(
                validate_logical_type("t", lt, bad).is_err(),
                "bad value must fail for {}",
                lt.as_str()
            );
        }
        // Range-helper edges: non-numeric input and below-min values.
        assert!(validate_logical_type("t", &LogicalType::Int8, &json!("x")).is_err());
        assert!(validate_logical_type("t", &LogicalType::UInt8, &json!(-1)).is_err());
        assert!(validate_logical_type("t", &LogicalType::UInt8, &json!("x")).is_err());
    }

    #[test]
    fn entry_points_and_shapes() {
        // Display renders `path: message`.
        let f = ValidationFailure {
            path: "s.c".into(),
            message: "boom".into(),
        };
        assert_eq!(format!("{f}"), "s.c: boom");
        // Top level must be an object.
        assert!(validate_json_against_schema(&spec(), &serde_json::json!([1])).is_err());
        // Public `validate_column`: missing and null handling.
        let c = col("c", LogicalType::Utf8, false);
        assert!(validate_column("s", &c, None).is_err());
        assert!(validate_column("s", &c, Some(&serde_json::Value::Null)).is_err());
        let cn = col("c", LogicalType::Utf8, true);
        validate_column("s", &cn, None).unwrap();
        validate_column("s", &cn, Some(&serde_json::Value::Null)).unwrap();
        // Public `validate_logical_type` dispatches.
        validate_logical_type("t", &LogicalType::Utf8, &serde_json::json!("a")).unwrap();
        // Table rejects non-objects, List rejects non-arrays.
        let t = LogicalType::Table {
            fields: vec![col("x", LogicalType::Utf8, false)],
        };
        assert!(validate_logical_type("t", &t, &serde_json::json!([1])).is_err());
        let l = LogicalType::List {
            element: Box::new(LogicalType::Utf8),
        };
        assert!(validate_logical_type("t", &l, &serde_json::json!({"a": 1})).is_err());
    }

    #[test]
    fn list_validates_elements() {
        let spec = TableSchema {
            id: "l".into(),
            version: "1".into(),
            description: None,
            order_significant: true,
            columns: vec![ColumnSpec {
                name: "tags".into(),
                logical_type: LogicalType::List {
                    element: Box::new(LogicalType::Utf8),
                },
                nullable: false,
                description: None,
                attrs: BTreeMap::new(),
            }],
        };
        validate_json_against_schema(&spec, &serde_json::json!({"tags": ["a", "b"]})).unwrap();
        assert!(validate_json_against_schema(&spec, &serde_json::json!({"tags": "ab"})).is_err());
        assert!(
            validate_json_against_schema(&spec, &serde_json::json!({"tags": ["a", 1]})).is_err()
        );
        assert!(
            validate_json_against_schema(&spec, &serde_json::json!({"tags": ["a", null]})).is_err()
        );
        assert!(validate_json_against_schema(&spec, &serde_json::json!({})).is_err());
    }
}
