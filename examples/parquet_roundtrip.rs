//! Read/write Parquet files through a sealed schema.
//!
//! The sealed [`TableSchema`](schema_seal::TableSchema) is the single source
//! of truth: the Arrow schema is derived from the *verified* spec via the
//! shared [`schema_seal::to_arrow_schema`] converter (optional `arrow`
//! feature — never hand-written twice), the batch is written, read back, and
//! the file's schema is required to match the sealed spec before any row is
//! trusted. Scalar `LogicalType`s map 1:1 to Arrow; `Table` maps to `Struct`
//! and `Custom` defaults to `Utf8` storage (use `to_arrow_schema_with_custom`
//! if you need narrower physical types).
//!
//! Run: `cargo run --example parquet_roundtrip --features arrow [output.parquet]`
//! (this example requires the `arrow` feature).

use arrow::array::{
    ArrayRef, Int64Array, RecordBatch, RecordBatchReader, StringArray, StructArray,
};
use arrow::datatypes::{DataType, Field, Fields};
use parquet::arrow::arrow_reader::ParquetRecordBatchReaderBuilder;
use parquet::arrow::ArrowWriter;
use schema_seal::{
    to_arrow_schema, ColumnSpec, LogicalType, SchemaMetadata, SealedFile, StampPolicy, TableSchema,
    Validate, Validator,
};
use std::sync::Arc;

/// Demo spec: two scalars, one integer, one nested table.
pub fn demo_spec() -> TableSchema {
    TableSchema {
        id: "holdings".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![
            ColumnSpec::new(
                "ticker_symbol",
                LogicalType::Utf8,
                false,
                "Directory ticker.",
            ),
            ColumnSpec::new("cik", LogicalType::Utf8, true, "Zero-padded CIK."),
            ColumnSpec::new("shares", LogicalType::Int64, true, "Share count."),
            ColumnSpec::new(
                "address",
                LogicalType::Table {
                    fields: vec![
                        ColumnSpec::new("street", LogicalType::Utf8, true, "Street."),
                        ColumnSpec::new("zip", LogicalType::Utf8, true, "ZIP."),
                    ],
                },
                true,
                "Mailing address.",
            ),
        ],
    }
}

/// Derive the runtime Arrow schema from a verified spec — via the shared
/// library converter, never duplicated here.
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use ed25519_dalek::SigningKey;

    let out = std::env::args().nth(1).map_or_else(
        || std::env::temp_dir().join("schema_seal_parquet_roundtrip.parquet"),
        std::path::PathBuf::from,
    );

    // 1. Seal the spec, then verify before trusting a single byte of it.
    let sk = SigningKey::generate(&mut rand::rng());
    let vk = sk.verifying_key();
    let sealed = SealedFile::seal(
        demo_spec(),
        &sk,
        SchemaMetadata::default(),
        "2026-12-01T00:00:00Z",
    )?;
    let verified = sealed.verify_schema(&vk)?.clone();

    // 2. Derive the Arrow schema from the verified spec — never duplicated.
    let arrow_schema = to_arrow_schema(&verified)?;
    let arrow_schema_ref = Arc::new(arrow_schema);

    // 3. Build a two-row batch matching the spec.
    let batch = RecordBatch::try_new(
        Arc::clone(&arrow_schema_ref),
        vec![
            Arc::new(StringArray::from(vec!["AAPL", "MSFT"])) as ArrayRef,
            Arc::new(StringArray::from(vec![Some("0000320193"), None])) as ArrayRef,
            Arc::new(Int64Array::from(vec![Some(100), Some(200)])) as ArrayRef,
            Arc::new(StructArray::new(
                Fields::from(vec![
                    Field::new("street", DataType::Utf8, true),
                    Field::new("zip", DataType::Utf8, true),
                ]),
                vec![
                    Arc::new(StringArray::from(vec!["Main St", "Broadway"])) as ArrayRef,
                    Arc::new(StringArray::from(vec![Some("12345"), None])) as ArrayRef,
                ],
                None,
            )) as ArrayRef,
        ],
    )?;

    // 4. Write.
    let file = std::fs::File::create(&out)?;
    let mut writer = ArrowWriter::try_new(file, Arc::clone(&arrow_schema_ref), None)?;
    writer.write(&batch)?;
    writer.close()?;
    println!("wrote {} ({} rows)", out.display(), batch.num_rows());

    // 5. Read back, enforcing the lock: the file schema must match the sealed
    //    spec before any row is trusted - drift fails the run. This file was
    //    written from the unstamped schema, and Parquet readers drop
    //    top-level Arrow metadata on read-back anyway, so the stamp policy
    //    is Ignore here; with a stamped footer, validate a `Stamped`
    //    target carrying the footer metadata instead.
    let file = std::fs::File::open(&out)?;
    let reader = ParquetRecordBatchReaderBuilder::try_new(file)?.build()?;
    Validator::strict(&verified)?
        .with_stamp(StampPolicy::Ignore)
        .validate(reader.schema().as_ref())?;
    let read: Vec<RecordBatch> = reader.collect::<Result<_, _>>()?;
    assert_eq!(read.iter().map(RecordBatch::num_rows).sum::<usize>(), 2);
    let tickers = read[0]
        .column(0)
        .as_any()
        .downcast_ref::<StringArray>()
        .ok_or("ticker_symbol must be Utf8")?;
    assert_eq!(tickers.value(0), "AAPL");
    assert_eq!(tickers.value(1), "MSFT");
    println!(
        "ok: {} v{} round-trips through parquet (fp {})",
        verified.id,
        verified.version,
        verified.fingerprint_hex()
    );
    Ok(())
}
