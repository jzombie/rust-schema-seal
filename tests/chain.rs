//! Fixture test: full v1→v10 chain verifies, each step `BACKWARD_TRANSITIVE`
//! (new readers read all older data; these append-only nullable steps also
//! preserve the prefix for old readers).
//! Run: `cargo test --test chain`

use schema_seal::{verifying_key_from_hex, SealedFile};
use std::path::PathBuf;

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn name_for(v: u32) -> String {
    if v == 1 {
        "v1_tenk_raw.sealed.json".into()
    } else if v == 2 {
        "v2_tenk_raw_append_nullable.sealed.json".into()
    } else {
        format!("v{v}_tenk_raw.sealed.json")
    }
}

#[test]
fn chain_v1_to_v10_verifies_and_stays_backward_compatible() {
    let vk_hex = std::fs::read_to_string(fixtures().join("v1_tenk_raw.pub.hex")).unwrap();
    let vk = verifying_key_from_hex(vk_hex.trim()).unwrap();

    let mut prev: Option<schema_seal::TableSchema> = None;
    let mut fps: Vec<String> = Vec::new();
    for v in 1..=10u32 {
        let name = name_for(v);
        let s = std::fs::read_to_string(fixtures().join(&name)).expect("chain fixture exists");
        let sealed = SealedFile::from_json(&s).expect("chain fixture parses");
        // Verified extraction: schema released only after signature check.
        let raw_supersedes = sealed.metadata.supersedes.clone();
        let schema = sealed
            .verify_into_schema(&vk)
            .expect("chain fixture verifies");
        assert_eq!(schema.id, "tenk_raw");
        assert_eq!(schema.version, v.to_string());
        fps.push(schema.fingerprint_hex());
        // 4 cols at v1, +1 per version → 13 at v10.
        assert_eq!(schema.columns.len(), 4 + (v - 1) as usize, "v{v} width");

        if let Some(p) = &prev {
            // `supersedes` is unsigned advisory metadata: anyone can rewrite
            // it on disk without breaking `verify()`. Chain continuity is
            // proven by diffing schemas below, never by trusting this field.
            assert_eq!(raw_supersedes.as_deref(), Some(p.version.as_str()));
            schema_seal::require_backward_compatible(p, &schema)
                .expect("each step must be backward compatible");
            // Old-reader property: every old column keeps name/type/nullability/order.
            for (i, old_col) in p.columns.iter().enumerate() {
                let new_col = &schema.columns[i];
                assert_eq!(new_col.name, old_col.name);
                assert_eq!(new_col.logical_type, old_col.logical_type);
                assert_eq!(new_col.nullable, old_col.nullable);
            }
        }
        prev = Some(schema);
    }

    // Pinned endpoint content ids (recomputed, never stored or trusted).
    assert_eq!(
        fps[0],
        "d72950f3ec83af456d19133a5e6d583d7c1f7157df780013eec058e742a8f3ab"
    );
    assert_eq!(
        fps[9],
        "90cb3b75bc047161d400c2809cd0f4596d34cc4a406e16e221addcf17a406a27"
    );

    // Endpoints: v1 reader sees its 4 columns intact at the head of v10.
    let v1 = SealedFile::from_json(&std::fs::read_to_string(fixtures().join(name_for(1))).unwrap())
        .unwrap()
        .verify_into_schema(&vk)
        .unwrap();
    let v10 = prev.unwrap();
    assert_eq!(&v10.columns[..4], &v1.columns[..]);
}
