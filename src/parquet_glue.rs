//! Optional Parquet glue (`parquet` feature): stamp-aware footer
//! metadata for the unified [`crate::Validator`].
//!
//! `ArrowWriter` embeds the Arrow schema (stamp included) in the
//! footer, but `ParquetRecordBatchReaderBuilder` drops top-level
//! schema metadata when it reconstructs `reader.schema()`, so a
//! required-stamp validation of the read-back schema can never pass.
//! Two pieces here close that gap without touching the core:
//!
//! * [`MetadataMap`] is implemented for
//!   `FileMetaData`, so the footer key-value metadata can back a
//!   [`Stamped` wrapper](crate::Stamped) validation target.
//! * [`seal_writer_properties`](crate::parquet_glue::seal_writer_properties) builds `WriterProperties` carrying the
//!   spec's `schema_seal.*` stamp as footer key-value metadata (via
//!   [`TableSchema::seal_metadata`]), so the stamp survives writers
//!   that do not embed an Arrow schema at all.

use parquet::file::metadata::{FileMetaData, KeyValue, ParquetMetaData};
use parquet::file::properties::WriterProperties;

use crate::arrow_mapping::MetadataMap;
use crate::TableSchema;

impl MetadataMap for FileMetaData {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.key_value_metadata()?
            .iter()
            .find(|kv| kv.key == key)
            .and_then(|kv| kv.value.as_deref())
    }
}

impl MetadataMap for ParquetMetaData {
    fn get_meta(&self, key: &str) -> Option<&str> {
        self.file_metadata().get_meta(key)
    }
}

/// `WriterProperties` carrying `spec`'s `schema_seal.*` stamp as
/// footer key-value metadata. Pass to `ArrowWriter::try_new` in place
/// of `None` properties; read back with
/// [`Stamped` wrapper](crate::Stamped) over the builder's `FileMetaData`.
pub fn seal_writer_properties(spec: &TableSchema) -> WriterProperties {
    let kv: Vec<KeyValue> = spec
        .seal_metadata()
        .into_iter()
        .map(|(k, v)| KeyValue::new(k.to_owned(), v))
        .collect();
    WriterProperties::builder()
        .set_key_value_metadata(Some(kv))
        .build()
}
