//! Adversarial parser tests: hostile schemas and hostile bytes must
//! produce `Err`, never a panic.
//!
//! Covers `SealedFile::seal` / `from_json` / `verify`, `diff`,
//! `verifying_key_from_hex`, and serde round-trips. Deterministic:
//! fixed-seed `StdRng`, fixed timestamp. Run: `cargo test --test parser_fuzz`.

use rand::{rngs::StdRng, Rng, RngExt, SeedableRng};
use schema_seal::{diff, verifying_key_from_hex, ColumnSpec, LogicalType, SealedFile, TableSchema};
use std::collections::BTreeMap;

const SEED: u64 = 0xF422_1EAF;
const SEALED_AT: &str = "2026-01-01T00:00:00Z";

const TOKENS: &[&str] = &[
    "|",
    "`",
    "\\",
    "\\|",
    "&",
    "<",
    ">",
    "\"",
    "'",
    "\n",
    "\r\n",
    "\r",
    " ",
    ".",
    ":",
    ",",
    "(",
    ")",
    "{",
    "}",
    "[",
    "]",
    "=",
    "-",
    "é",
    "😀",
    "…",
    "null",
    "true",
    "99999999999999999999999",
    "+11",
    "011",
    " 1 ",
    "</text>",
    "\u{0}",
    "\u{7f}",
    "\u{2028}",
    "\t",
];

fn gen_string(rng: &mut StdRng, max_tokens: usize) -> String {
    let n = rng.random_range(0..=max_tokens);
    let mut s = String::new();
    for _ in 0..n {
        s.push_str(TOKENS[rng.random_range(0..TOKENS.len())]);
    }
    s
}

fn gen_type(rng: &mut StdRng, depth: usize) -> LogicalType {
    if depth < 20 && rng.random_bool(0.3) {
        let fields = (0..rng.random_range(0..=3))
            .map(|_| gen_col(rng, depth + 1))
            .collect();
        return LogicalType::Table { fields };
    }
    match rng.random_range(0..=6) {
        0 => LogicalType::Utf8,
        1 => LogicalType::Int64,
        2 => LogicalType::Decimal128 {
            precision: rng.random(),
            scale: rng.random(),
        },
        3 => LogicalType::Custom {
            name: gen_string(rng, 3),
            params: BTreeMap::new(),
        },
        4 => LogicalType::Custom {
            name: gen_string(rng, 2),
            params: [(gen_string(rng, 2), gen_string(rng, 3))]
                .into_iter()
                .collect(),
        },
        5 => LogicalType::custom_with_params("tag", [("allow", "a|b\nc")]),
        _ => LogicalType::Boolean,
    }
}

fn gen_desc(rng: &mut StdRng) -> Option<String> {
    match rng.random_range(0..=5) {
        0 | 1 => None,
        2 => Some(String::new()),
        3 => Some("   \n ".to_string()),
        _ => Some(gen_string(rng, 5)),
    }
}

fn gen_col(rng: &mut StdRng, depth: usize) -> ColumnSpec {
    ColumnSpec::new_without_description(
        gen_string(rng, 4),
        gen_type(rng, depth),
        rng.random_bool(0.5),
    )
    .with_optional_description(gen_desc(rng))
    .with_attr(gen_string(rng, 2), gen_string(rng, 3))
}

fn gen_schema(rng: &mut StdRng) -> TableSchema {
    TableSchema {
        id: gen_string(rng, 3),
        version: gen_string(rng, 2),
        description: gen_desc(rng),
        order_significant: rng.random_bool(0.5),
        columns: (0..rng.random_range(0..=4))
            .map(|_| gen_col(rng, 0))
            .collect(),
    }
}

fn signing_key(rng: &mut StdRng) -> ed25519_dalek::SigningKey {
    // Deterministic key derivation from RNG output (keeps the fixed-seed
    // fuzz reproducible without a `CryptoRng`-bound generator).
    let mut seed = [0u8; 32];
    rng.fill_bytes(&mut seed);
    ed25519_dalek::SigningKey::from_bytes(&seed)
}

#[test]
fn seal_verify_never_panics_on_hostile_schemas() {
    let mut rng = StdRng::seed_from_u64(SEED);
    for _ in 0..300 {
        let schema = gen_schema(&mut rng);
        // Canonical bytes + fingerprint are pure serialization: infallible.
        let bytes = schema.canonical_bytes();
        assert_eq!(bytes, schema.canonical_bytes(), "deterministic");
        assert_eq!(schema.fingerprint_hex().len(), 64);

        let sk = signing_key(&mut rng);
        match SealedFile::seal(schema.clone(), &sk, Default::default(), SEALED_AT) {
            Err(_) => {} // invalid input rejected — the safe path
            Ok(sealed) => {
                sealed
                    .verify(&sk.verifying_key())
                    .expect("own seal verifies");
                // JSON round-trip preserves the seal.
                let json = sealed.to_json_pretty();
                let back = SealedFile::from_json(&json).expect("own json parses");
                back.verify(&sk.verifying_key())
                    .expect("round-trip verifies");
                assert_eq!(
                    back.unverified_schema().fingerprint_hex(),
                    sealed.unverified_schema().fingerprint_hex()
                );
                // Wrong key must fail, not panic.
                let other = signing_key(&mut rng);
                assert!(back.verify(&other.verifying_key()).is_err());
                // Diff against another hostile schema must not panic.
                let _ = diff(sealed.unverified_schema(), &schema);
            }
        }
    }
}

#[test]
fn byte_mutations_of_valid_seal_never_panic() {
    let mut rng = StdRng::seed_from_u64(SEED + 1);
    let sk = signing_key(&mut rng);
    // Build a known-valid schema without relying on struct order tricks.
    let schema = TableSchema {
        id: "tenk_raw".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("c", LogicalType::Utf8, true, "C.")],
    };
    let sealed = SealedFile::seal(schema, &sk, Default::default(), SEALED_AT).expect("valid seals");
    let valid = sealed.to_json_pretty();

    for _ in 0..500 {
        let mut bytes = valid.clone().into_bytes();
        match rng.random_range(0..=4) {
            // Truncate at a random point (incl. empty and full).
            0 => bytes.truncate(rng.random_range(0..=bytes.len())),
            // Flip random bytes.
            1 => {
                for _ in 0..rng.random_range(1..=8) {
                    if !bytes.is_empty() {
                        let i = rng.random_range(0..bytes.len());
                        bytes[i] = rng.random();
                    }
                }
            }
            // Splice a hostile token at a random point.
            2 => {
                let tok = TOKENS[rng.random_range(0..TOKENS.len())].as_bytes();
                let i = rng.random_range(0..=bytes.len());
                bytes.splice(i..i, tok.iter().cloned());
            }
            // Duplicate a random slice.
            _ => {
                if !bytes.is_empty() {
                    let a = rng.random_range(0..bytes.len());
                    let b = rng.random_range(a..bytes.len().min(a + 64));
                    let dup = bytes[a..b].to_vec();
                    bytes.splice(b..b, dup);
                }
            }
        }
        // `from_utf8_lossy`: even invalid UTF-8 must not panic the parser.
        let s = String::from_utf8_lossy(&bytes).into_owned();
        match SealedFile::from_json(&s) {
            Err(_) => {}
            Ok(parsed) => {
                // Parsed hostile bytes: verify/diff/fingerprint must be total.
                let _ = parsed.verify(&sk.verifying_key());
                let _ = parsed.unverified_schema().fingerprint_hex();
                let _ = parsed.unverified_schema().canonical_bytes();
            }
        }
    }
}

#[test]
fn deep_nesting_is_rejected_safely() {
    // 500-deep JSON: serde recursion (limit 128) or validation must say
    // `Err` — a stack overflow or panic is the failure mode under test.
    let mut s = String::from(
        r#"{"id":"d","version":"1","order_significant":true,"columns":[{"name":"c","logical_type":"#,
    );
    for _ in 0..500 {
        s.push_str(r#"{"table":{"fields":[{"name":"f","logical_type":"#);
    }
    s.push_str(r#""utf8","nullable":true,"description":"d"}"#);
    for _ in 0..500 {
        s.push_str(r#"}]},"nullable":true,"description":"d"}"#);
    }
    s.push_str(r#"}]}"#);
    match serde_json::from_str::<TableSchema>(&s) {
        Err(_) => {}
        Ok(schema) => {
            let mut rng = StdRng::seed_from_u64(SEED + 2);
            let sk = signing_key(&mut rng);
            assert!(
                SealedFile::seal(schema, &sk, Default::default(), SEALED_AT).is_err(),
                "over-depth must be rejected"
            );
        }
    }

    // Programmatic over-depth (MAX+1 tables) also rejects, never panics.
    let mut inner = LogicalType::Utf8;
    for i in (0..schema_seal::MAX_NESTING_DEPTH + 1).rev() {
        inner = LogicalType::Table {
            fields: vec![ColumnSpec::new(format!("lvl{i}"), inner, true, "D.")],
        };
    }
    let deep = TableSchema {
        id: "deep".into(),
        version: "1".into(),
        description: None,
        order_significant: true,
        columns: vec![ColumnSpec::new("root", inner, true, "R.")],
    };
    let mut rng = StdRng::seed_from_u64(SEED + 3);
    let sk = signing_key(&mut rng);
    assert!(SealedFile::seal(deep, &sk, Default::default(), SEALED_AT).is_err());
}

#[test]
fn key_parsing_never_panics() {
    let mut rng = StdRng::seed_from_u64(SEED + 4);
    for _ in 0..200 {
        let s = gen_string(&mut rng, 5);
        let _ = verifying_key_from_hex(&s);
    }
    // Valid key round-trips; nearby mutations fail cleanly.
    let mut rng = StdRng::seed_from_u64(SEED + 5);
    let sk = signing_key(&mut rng);
    let hex_key = hex::encode(sk.verifying_key().as_bytes());
    verifying_key_from_hex(&hex_key).expect("valid key parses");
    let mut bad = hex_key.into_bytes();
    if !bad.is_empty() {
        bad[0] = if bad[0] == b'0' { b'1' } else { b'0' };
        let _ = verifying_key_from_hex(&String::from_utf8_lossy(&bad));
    }
}

#[test]
fn hostile_schemas_serde_round_trip_exactly() {
    // Deserialization performs no validation, so any constructed schema —
    // even one `seal()` would reject — must survive a JSON round-trip.
    let mut rng = StdRng::seed_from_u64(SEED + 6);
    for _ in 0..200 {
        let schema = gen_schema(&mut rng);
        let json = serde_json::to_string(&schema).expect("serializes");
        let back: TableSchema = serde_json::from_str(&json).expect("deserializes");
        assert_eq!(schema, back, "round-trip exact");
    }
}
