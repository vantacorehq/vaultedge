# vaultedge

An in-memory Rust token vault with HMAC-SHA256 authenticated tokens, expiry, per-token revocation, subject-wide revocation, and an audit event log.

## Security model

- Uses HMAC-SHA256 from the `hmac` and `sha2` crates; no custom or non-cryptographic hash is used for authentication.
- Requires a root key of at least 32 bytes. Supply a cryptographically random key from a secret manager; never hard-code production secrets.
- Authenticates token ID, subject, expiry, and the complete ordered scope list using length-prefixed fields and a versioned domain separator.
- Uses the HMAC crate's constant-time verification routine.
- Rejects malformed, modified, unknown, expired, and revoked tokens.

## Important limits

The token registry, revocation state, and audit log are held in process memory. They disappear on restart and are not shared across instances. This is a building block for a single-process service, not a distributed identity system, persistent session store, or replacement for a mature identity provider. Persist state and coordinate revocation externally before using multiple replicas.

Tokens contain only an ID, expiry, and signature. The corresponding subject and scopes are resolved from the local registry, so a token cannot be verified by another process without the same persisted registry.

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
```

## License

MIT
