//! Parquet round-trip through the unified [`Validator`] (`parquet`
//! feature): the stamp travels in footer key-value metadata, so a
//! read-back schema/batch validates via `Stamped` even though the
//! reader drops top-level Arrow schema metadata.
#![cfg(feature = "parquet")]

use std::sync::Arc;

use arrow_array::{ArrayRef, Int64Array, RecordBatchReader, StringArray};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ArrowWriter;
use schema_seal::arrow_schema::Schema as ArrowSchema;
use schema_seal::{
    parquet_glue::seal_writer_properties, ColumnSpec, LogicalType, StampPolicy, Stamped,
    TableSchema, Validate, Validator,
};

fn spec() -> TableSchema {
    TableSchema {
        id: "demo".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            ColumnSpec::new("ticker", LogicalType::Utf8, false, "T."),
            ColumnSpec::new("shares", LogicalType::Int64, true, "S."),
        ],
    }
}

#[test]
fn parquet_readback_validates_via_footer_stamp() {
    let spec = spec();
    let validator = Validator::strict(&spec).unwrap();
    let batch = validator
        .build_record_batch(
            Arc::new(schema_seal::to_sealed_arrow_schema(&spec).unwrap()),
            vec![
                (
                    "ticker",
                    Arc::new(StringArray::from(vec!["AAPL"])) as ArrayRef,
                ),
                (
                    "shares",
                    Arc::new(Int64Array::from(vec![Some(100)])) as ArrayRef,
                ),
            ],
        )
        .unwrap();

    let path = std::env::temp_dir().join(format!(
        "schema-seal-parquet-validator-{}.parquet",
        std::process::id()
    ));
    let file = std::fs::File::create(&path).unwrap();
    let mut writer =
        ArrowWriter::try_new(file, batch.schema(), Some(seal_writer_properties(&spec))).unwrap();
    writer.write(&batch).unwrap();
    writer.close().unwrap();

    let file = std::fs::File::open(&path).unwrap();
    let builder = ParquetRecordBatchReaderBuilder::try_new(file).unwrap();
    let footer = builder.metadata().clone();
    let reader = builder.build().unwrap();
    let read_schema = reader.schema();

    // Plain validation still fails: the reader dropped the stamp.
    assert!(validator.validate(read_schema.as_ref()).is_err());
    // Stamped with the footer metadata, schema and batch both pass.
    let stamped_schema: Stamped<'_, ArrowSchema, _> = Stamped {
        inner: read_schema.as_ref(),
        metadata: &*footer,
    };
    validator.validate(&stamped_schema).unwrap();

    let batches: Vec<_> = reader.collect::<Result<_, _>>().unwrap();
    let stamped_batch = Stamped {
        inner: &batches[0],
        metadata: &*footer,
    };
    validator.validate(&stamped_batch).unwrap();

    // StampPolicy::Ignore also passes the bare read-back schema.
    let ignore = Validator::strict(&spec)
        .unwrap()
        .with_stamp(StampPolicy::Ignore);
    ignore.validate(read_schema.as_ref()).unwrap();

    let _ = std::fs::remove_file(&path);
}
