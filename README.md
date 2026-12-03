# vaultedge

An in-memory Rust opaque-token vault with HMAC-SHA256 authentication, expiry, per-token revocation, subject-wide revocation, and bounded audit events. Tokens are registry-backed; they are not JWTs.

## Security model

- Uses HMAC-SHA256 from the `hmac` and `sha2` crates; no custom or non-cryptographic hash is used for authentication.
- Requires a root key of at least 32 bytes. Supply a cryptographically random key from a secret manager; never hard-code production secrets.
- Zeroizes the vault's owned root-key buffer when the vault is dropped. The caller remains responsible for the source key buffer.
- Limits subjects to 256 bytes and scopes to 64 unique values of at most 128 bytes each. Scope strings are restricted to a conservative ASCII character set.
- Limits encoded tokens to 4 KiB and token lifetime to 1–3,600 seconds.
- Authenticates token ID, subject, expiry, and the complete ordered scope list using length-prefixed fields and a versioned domain separator.
- Uses the HMAC crate's constant-time verification routine.
- Rejects malformed, modified, unknown, expired, and revoked tokens.

## Important limits

The token registry, revocation state, and audit log are held in process memory. They disappear on restart and are not shared across instances. The active token registry is capped at 100,000 entries and expired tokens are reclaimed before issuing new ones. The subject-revocation registry is capped at 50,000 entries. The audit log retains at most 100,000 recent events; `dropped_audit_events()` reports how many older events were discarded. This is a building block for a single-process service, not a distributed identity system, persistent session store, or replacement for a mature identity provider. Persist state and coordinate revocation externally before using multiple replicas.

Tokens contain only an ID, expiry, and signature. The corresponding subject and scopes are resolved from the local registry, so a token cannot be verified by another process without the same persisted registry. This crate does not implement root-key rotation, persistence, distributed revocation, or JWT interoperability.

## API sketch

```rust
use vaultedge::{TokenRequest, Vault};

let key = std::env::var("VAULTEDGE_KEY")?.into_bytes();
let mut vault = Vault::new(&key);
let issued = vault.issue(&TokenRequest {
    subject: "billing-worker",
    ttl_secs: 300,
    scopes: &["invoice:read", "invoice:write"],
})?;
let claims = vault.verify(&issued.token)?;
assert_eq!(claims.subject, "billing-worker");
# Ok::<(), Box<dyn std::error::Error>>(())
```

## Validation

```sh
cargo fmt --all -- --check
cargo check --all-targets
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --release --all-targets
```

## License

MIT
