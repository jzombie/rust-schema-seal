# Security Policy

## Supported versions

| Version | Supported          |
| ------- | ------------------ |
| 0.5.x   | :white_check_mark: |
| 0.4.x   | :x:                |
| 0.3.x   | :x:                |
| 0.2.x   | :x:                |
| 0.1.x   | :x:                |

## Reporting a vulnerability

**Do not open a public issue for security reports.**

Use GitHub Private Vulnerability Reporting for this repository. If that
is unavailable, contact the maintainers privately and include:

- crate version and commit hash,
- `*.sealed.json` / `keys.json` reproduction if applicable,
- impact assessment (signature bypass, canonicalization divergence,
  trust-store bypass).

We target an initial response within 14 days.

## Scope

In scope: `SealedFile::verify` / `TrustStore::*` signature and
trust-anchor checks, `canonical_bytes` determinism, `diff` / `seal_next`
compatibility enforcement, `TrustStore::load` filesystem validation.

Out of scope: `metadata.*` advisory fields (unsigned by design),
downstream Arrow/Parquet mapping correctness, key ceremony / key storage
practices in consuming repositories.

See `SPEC.md` §9 (Security considerations) for the threat model.
