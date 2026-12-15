//! End-to-end CLI tests: drive the `schema-seal` binary as a subprocess.
//! Run: `cargo test --test cli --features cli`
//! The `cli` test target carries `required-features = ["cli"]`, so the
//! binary is always built when these tests run.

use std::path::Path;
use std::process::{Command, Output, Stdio};

fn bin() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_schema-seal"))
}

fn tmpdir(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("schema-seal-cli-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn run(bin: &Path, args: &[&str], stdin_data: Option<&str>) -> Output {
    let mut child = Command::new(bin)
        .args(args)
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn schema-seal");
    if let Some(data) = stdin_data {
        use std::io::Write as _;
        child
            .stdin
            .take()
            .expect("piped stdin")
            .write_all(data.as_bytes())
            .expect("write stdin");
    }
    child.wait_with_output().expect("wait schema-seal")
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn v1_schema() -> serde_json::Value {
    serde_json::json!({
        "id": "cli_demo",
        "version": "1",
        "order_significant": true,
        "columns": [
            {"name": "id", "logical_type": "utf8", "nullable": false}
        ]
    })
}

fn write_schema(dir: &Path, name: &str, v: &serde_json::Value) -> std::path::PathBuf {
    let p = dir.join(name);
    std::fs::write(&p, serde_json::to_string_pretty(v).unwrap()).unwrap();
    p
}

#[test]
fn help_and_version_exit_zero() {
    let b = bin();
    for args in [
        ["--help"].as_slice(),
        ["--version"].as_slice(),
        ["seal", "--help"].as_slice(),
    ] {
        let out = run(b, args, None);
        assert!(out.status.success(), "{args:?} must exit 0");
    }
}

#[test]
fn keygen_seal_verify_roundtrip() {
    let b = bin();
    let dir = tmpdir("roundtrip");
    let sk = dir.join("a.hex");
    let pk = dir.join("a.pub");

    let out = run(
        b,
        &[
            "keygen",
            "--secret-out",
            sk.to_str().unwrap(),
            "--pub-out",
            pk.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "keygen: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(std::fs::read_to_string(&sk).unwrap().trim().len(), 64);
    assert_eq!(std::fs::read_to_string(&pk).unwrap().trim().len(), 64);

    let v1 = write_schema(&dir, "v1.json", &v1_schema());
    let sealed = dir.join("v1.sealed.json");
    let out = run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            sk.to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--out",
            sealed.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "seal: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify via raw public key.
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            sealed.to_str().unwrap(),
            "--pubkey",
            pk.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "verify: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Pin via expected schema file.
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            sealed.to_str().unwrap(),
            "--pubkey",
            pk.to_str().unwrap(),
            "--schema",
            v1.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "verify --schema: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Pin via version plus fingerprint.
    let fp = stdout(&run(
        b,
        &["fingerprint", "--schema", v1.to_str().unwrap()],
        None,
    ));
    assert_eq!(fp.len(), 64, "fingerprint must be 32 bytes hex");
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            sealed.to_str().unwrap(),
            "--pubkey",
            pk.to_str().unwrap(),
            "--pin-version",
            "1",
            "--pin-fingerprint",
            &fp,
        ],
        None,
    );
    assert!(
        out.status.success(),
        "verify pins: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Fingerprint via stdin agrees with the file path form.
    let raw = std::fs::read_to_string(&v1).unwrap();
    let via_stdin = run(b, &["fingerprint", "--schema", "-"], Some(&raw));
    assert!(via_stdin.status.success());
    assert_eq!(stdout(&via_stdin), fp);

    // Single-file chain verifies.
    let out = run(
        b,
        &[
            "verify-chain",
            "--chain",
            sealed.to_str().unwrap(),
            "--pubkey",
            pk.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "verify-chain: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Schema file via stdin seals to identical bytes.
    let via_stdin = run(
        b,
        &[
            "seal",
            "--schema",
            "-",
            "--key",
            sk.to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
        ],
        Some(&raw),
    );
    assert!(via_stdin.status.success());
    let a: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sealed).unwrap()).unwrap();
    let c: serde_json::Value = serde_json::from_str(&stdout(&via_stdin)).unwrap();
    assert_eq!(a, c, "stdin and file seal paths must agree");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn keygen_refuses_overwrite() {
    let b = bin();
    let dir = tmpdir("overwrite");
    let sk = dir.join("a.hex");
    let pk = dir.join("a.pub");
    assert!(run(
        b,
        &[
            "keygen",
            "--secret-out",
            sk.to_str().unwrap(),
            "--pub-out",
            pk.to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    // Second keygen must fail closed, never clobbering key material.
    let out = run(
        b,
        &[
            "keygen",
            "--secret-out",
            sk.to_str().unwrap(),
            "--pub-out",
            pk.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "keygen must refuse overwrite");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rotation_and_chain_verify() {
    let b = bin();
    let dir = tmpdir("rotation");
    for k in ["a", "b"] {
        assert!(run(
            b,
            &[
                "keygen",
                "--secret-out",
                dir.join(format!("{k}.hex")).to_str().unwrap(),
                "--pub-out",
                dir.join(format!("{k}.pub")).to_str().unwrap(),
            ],
            None
        )
        .status
        .success());
    }
    let v1 = write_schema(&dir, "v1.json", &v1_schema());
    let mut v2 = v1_schema();
    v2["version"] = serde_json::json!("2");
    v2["columns"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            {"name": "note", "logical_type": "utf8", "nullable": true}
        ));
    let v2p = write_schema(&dir, "v2.json", &v2);

    let seal = |schema: &str, key: &str, at: &str, out: &str| {
        let r = run(
            b,
            &[
                "seal",
                "--schema",
                schema,
                "--key",
                key,
                "--sealed-at",
                at,
                "--out",
                out,
            ],
            None,
        );
        assert!(
            r.status.success(),
            "seal {schema}: {}",
            String::from_utf8_lossy(&r.stderr)
        );
    };
    let s1 = dir.join("v1.sealed.json");
    seal(
        v1.to_str().unwrap(),
        dir.join("a.hex").to_str().unwrap(),
        "2026-01-01T00:00:00Z",
        s1.to_str().unwrap(),
    );

    // Rotation: new key signs, old key authenticates.
    let s2 = dir.join("v2.sealed.json");
    let out = run(
        b,
        &[
            "seal-next",
            "--old",
            s1.to_str().unwrap(),
            "--schema",
            v2p.to_str().unwrap(),
            "--key",
            dir.join("b.hex").to_str().unwrap(),
            "--old-pubkey",
            dir.join("a.pub").to_str().unwrap(),
            "--sealed-at",
            "2026-02-01T00:00:00Z",
            "--out",
            s2.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "seal-next rotation: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            s2.to_str().unwrap(),
            "--pubkey",
            dir.join("b.pub").to_str().unwrap(),
        ],
        None,
    );
    assert!(out.status.success());

    // Self-rotation (no `--old-pubkey`): same-key v1/v2 chain verifies.
    let s2self = dir.join("v2self.sealed.json");
    let out = run(
        b,
        &[
            "seal-next",
            "--old",
            s1.to_str().unwrap(),
            "--schema",
            v2p.to_str().unwrap(),
            "--key",
            dir.join("a.hex").to_str().unwrap(),
            "--sealed-at",
            "2026-02-01T00:00:00Z",
            "--out",
            s2self.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "seal-next self: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let chain = format!("{},{}", s1.to_str().unwrap(), s2self.to_str().unwrap());
    let out = run(
        b,
        &[
            "verify-chain",
            "--chain",
            &chain,
            "--pubkey",
            dir.join("a.pub").to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "verify-chain: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn verify_rejects_bad_pins_and_missing_key() {
    let b = bin();
    let dir = tmpdir("badpins");
    assert!(run(
        b,
        &[
            "keygen",
            "--secret-out",
            dir.join("a.hex").to_str().unwrap(),
            "--pub-out",
            dir.join("a.pub").to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    let v1 = write_schema(&dir, "v1.json", &v1_schema());
    let s1 = dir.join("v1.sealed.json");
    assert!(run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            dir.join("a.hex").to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--out",
            s1.to_str().unwrap()
        ],
        None
    )
    .status
    .success());

    // No key material at all.
    let out = run(b, &["verify", "--sealed", s1.to_str().unwrap()], None);
    assert!(!out.status.success(), "verify without key must fail");

    // Wrong fingerprint.
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            s1.to_str().unwrap(),
            "--pubkey",
            dir.join("a.pub").to_str().unwrap(),
            "--pin-version",
            "1",
            "--pin-fingerprint",
            &"0".repeat(64),
        ],
        None,
    );
    assert!(!out.status.success(), "wrong pin must fail");

    // Schema mismatch.
    let mut other = v1_schema();
    other["columns"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            {"name": "extra", "logical_type": "utf8", "nullable": true}
        ));
    let otherp = write_schema(&dir, "other.json", &other);
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            s1.to_str().unwrap(),
            "--pubkey",
            dir.join("a.pub").to_str().unwrap(),
            "--schema",
            otherp.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "schema mismatch must fail");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn diff_exit_codes_and_breaking_seal_next() {
    let b = bin();
    let dir = tmpdir("diff");
    assert!(run(
        b,
        &[
            "keygen",
            "--secret-out",
            dir.join("a.hex").to_str().unwrap(),
            "--pub-out",
            dir.join("a.pub").to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    let v1 = write_schema(&dir, "v1.json", &v1_schema());
    let mut v2 = v1_schema();
    v2["version"] = serde_json::json!("2");
    v2["columns"]
        .as_array_mut()
        .unwrap()
        .push(serde_json::json!(
            {"name": "note", "logical_type": "utf8", "nullable": true}
        ));
    let v2p = write_schema(&dir, "v2.json", &v2);
    let mut v3 = v1_schema();
    v3["version"] = serde_json::json!("2");
    v3["columns"] = serde_json::json!([]);
    let v3p = write_schema(&dir, "v3.json", &v3);

    let minor = run(
        b,
        &[
            "diff",
            "--old",
            v1.to_str().unwrap(),
            "--new",
            v2p.to_str().unwrap(),
        ],
        None,
    );
    assert!(minor.status.success(), "append-only nullable must exit 0");
    let major = run(
        b,
        &[
            "diff",
            "--old",
            v1.to_str().unwrap(),
            "--new",
            v3p.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(major.status.code(), Some(2), "breaking diff must exit 2");

    // A breaking evolution cannot be sealed as next.
    let s1 = dir.join("v1.sealed.json");
    assert!(run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            dir.join("a.hex").to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--out",
            s1.to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    let out = run(
        b,
        &[
            "seal-next",
            "--old",
            s1.to_str().unwrap(),
            "--schema",
            v3p.to_str().unwrap(),
            "--key",
            dir.join("a.hex").to_str().unwrap(),
            "--sealed-at",
            "2026-02-01T00:00:00Z",
            "--out",
            dir.join("v3.sealed.json").to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "breaking seal-next must fail");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_error_paths_fail_closed() {
    let b = bin();
    let dir = tmpdir("errors");
    let sk = dir.join("a.hex");
    let pk = dir.join("a.pub");
    assert!(run(
        b,
        &[
            "keygen",
            "--secret-out",
            sk.to_str().unwrap(),
            "--pub-out",
            pk.to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    // Public-key material that cannot decode: bad hex and wrong length.
    let v1 = write_schema(&dir, "v1.json", &v1_schema());
    for bad_key in ["zzzz", &"00".repeat(31)] {
        let out = run(
            b,
            &[
                "seal",
                "--schema",
                v1.to_str().unwrap(),
                "--key",
                bad_key,
                "--sealed-at",
                "2026-01-01T00:00:00Z",
                "--out",
                dir.join("x.sealed.json").to_str().unwrap(),
            ],
            None,
        );
        assert!(!out.status.success(), "bad key {bad_key:?} must fail");
    }
    // Unwritable output: a directory where the lockfile should go.
    let out = run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            sk.to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--out",
            dir.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "directory --out must fail");
    // Notes ride along outside the envelope.
    let s1 = dir.join("v1.sealed.json");
    assert!(run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            sk.to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--note",
            "first cut",
            "--out",
            s1.to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    let mut v2 = v1_schema();
    v2["version"] = serde_json::json!("2");
    let v2p = write_schema(&dir, "v2.json", &v2);
    let out = run(
        b,
        &[
            "seal-next",
            "--old",
            s1.to_str().unwrap(),
            "--schema",
            v2p.to_str().unwrap(),
            "--key",
            sk.to_str().unwrap(),
            "--sealed-at",
            "2026-02-01T00:00:00Z",
            "--note",
            "second cut",
            "--out",
            dir.join("v2.sealed.json").to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "seal-next --note: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    // verify-chain without any key material.
    let out = run(b, &["verify-chain", "--chain", s1.to_str().unwrap()], None);
    assert!(!out.status.success(), "keyless verify-chain must fail");
    // Nonexistent key paths are not files, so they fall through to the
    // inline-hex branch and fail hex decoding there. Existing files with
    // bytes that are not valid UTF-8 exercise the `read_to_string` error
    // branch in both key loaders (`load_signing_key` via `seal --key`,
    // `load_verifying_key` via `verify --pubkey`).
    for bad_key in [
        dir.join("missing.hex").to_str().unwrap().to_string(),
        dir.join("missing.pub").to_str().unwrap().to_string(),
    ] {
        let out = run(
            b,
            &[
                "verify",
                "--sealed",
                s1.to_str().unwrap(),
                "--pubkey",
                &bad_key,
            ],
            None,
        );
        assert!(!out.status.success(), "missing key path must fail");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(
            err.contains("bad key:"),
            "missing path must fail as inline hex, got: {err}"
        );
    }
    let bad_utf8 = dir.join("bad_utf8.hex");
    std::fs::write(&bad_utf8, [0xffu8, 0xfe]).unwrap();
    let out = run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            bad_utf8.to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--out",
            dir.join("bad.sealed.json").to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "non-UTF8 key file must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("bad_utf8.hex"),
        "key read error must name the file, got: {err}"
    );
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            s1.to_str().unwrap(),
            "--pubkey",
            bad_utf8.to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "non-UTF8 pubkey file must fail");
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        err.contains("bad_utf8.hex"),
        "pubkey read error must name the file, got: {err}"
    );
    // Unreadable stdin: a directory fd as stdin fails the read.
    #[cfg(unix)]
    {
        let dir_fd = std::fs::File::open(&dir).unwrap();
        let out = Command::new(b)
            .args(["fingerprint", "--schema", "-"])
            .stdin(Stdio::from(dir_fd))
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn schema-seal")
            .wait_with_output()
            .expect("wait schema-seal");
        assert!(!out.status.success(), "directory stdin must fail");
    }
    // Unwritable public-key output.
    let out = run(
        b,
        &[
            "keygen",
            "--secret-out",
            dir.join("b.hex").to_str().unwrap(),
            "--pub-out",
            dir.join("missing").join("b.pub").to_str().unwrap(),
        ],
        None,
    );
    assert!(!out.status.success(), "unwritable pub-out must fail");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trust_dir_verifies_seal_and_chain() {
    let b = bin();
    let dir = tmpdir("trustdir");
    assert!(run(
        b,
        &[
            "keygen",
            "--secret-out",
            dir.join("a.hex").to_str().unwrap(),
            "--pub-out",
            dir.join("a.pub").to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    let pub_hex = std::fs::read_to_string(dir.join("a.pub")).unwrap();
    let pub_hex = pub_hex.trim();
    let vk = schema_seal::verifying_key_from_hex(pub_hex).unwrap();
    let key_id = schema_seal::key_id_for(&vk);

    let store = dir.join("trusted_keys");
    std::fs::create_dir_all(&store).unwrap();
    std::fs::write(store.join(format!("{key_id}.pub.hex")), pub_hex).unwrap();
    std::fs::write(
        store.join("keys.json"),
        serde_json::json!({"keys": [{
            "key_id": key_id,
            "algorithm": "ed25519",
            "scope": ["cli_demo"],
            "status": "active",
            "origin": "cli test",
            "pubkey_file": format!("{key_id}.pub.hex"),
        }]})
        .to_string(),
    )
    .unwrap();

    let v1 = write_schema(&dir, "v1.json", &v1_schema());
    let s1 = dir.join("v1.sealed.json");
    assert!(run(
        b,
        &[
            "seal",
            "--schema",
            v1.to_str().unwrap(),
            "--key",
            dir.join("a.hex").to_str().unwrap(),
            "--sealed-at",
            "2026-01-01T00:00:00Z",
            "--out",
            s1.to_str().unwrap()
        ],
        None
    )
    .status
    .success());
    let out = run(
        b,
        &[
            "verify",
            "--sealed",
            s1.to_str().unwrap(),
            "--trust-dir",
            store.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "trust-dir verify: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = run(
        b,
        &[
            "verify-chain",
            "--chain",
            s1.to_str().unwrap(),
            "--trust-dir",
            store.to_str().unwrap(),
        ],
        None,
    );
    assert!(
        out.status.success(),
        "trust-dir chain: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let _ = std::fs::remove_dir_all(&dir);
}
