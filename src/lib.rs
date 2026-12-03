//! vaultedge — pure Rust short-lived token vault.
//! Opaque HMAC-SHA256 tokens, expiry, bounded revocation and rolling audit state.

use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
type HmacSha256 = Hmac<Sha256>;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroize;

const MIN_ROOT_KEY_BYTES: usize = 32;
const MAX_SUBJECT_BYTES: usize = 256;
const MAX_SCOPE_COUNT: usize = 64;
const MAX_SCOPE_BYTES: usize = 128;
const MAX_TOKEN_BYTES: usize = 4096;
const MAX_REVOKED_SUBJECTS: usize = 50_000;
const MAX_ACTIVE_TOKENS: usize = 100_000;
const MAX_AUDIT_EVENTS: usize = 100_000;

/// Request to issue a token.
pub struct TokenRequest<'a> {
    pub subject: &'a str,
    pub ttl_secs: u64,
    pub scopes: &'a [&'a str],
}

/// Issued token.
#[derive(Debug, Clone)]
pub struct IssuedToken {
    pub token: String,
    pub id: u64,
    pub expires_at: u64,
}

/// Verified claims.
#[derive(Debug)]
pub struct Claims {
    pub subject: String,
    pub scopes: Vec<String>,
    pub expires_at: u64,
}

/// Audit event.
#[derive(Debug, Clone)]
pub enum AuditEvent {
    Issued { id: u64, subject: String, ttl: u64 },
    Verified { id: u64, subject: String },
    Revoked { id: u64, subject: String },
}

/// The vault.
pub struct Vault {
    root: Vec<u8>,
    next_id: u64,
    /// token_id → (subject, expires_at, revoked)
    tokens: HashMap<u64, (String, u64, bool)>,
    revoked_subjects: HashSet<String>,
    token_scopes: HashMap<u64, Vec<String>>,
    audit: Vec<AuditEvent>,
    dropped_audit_events: u64,
}

impl Vault {
    pub fn new(root_key: &[u8]) -> Self {
        Self {
            root: root_key.to_vec(),
            next_id: 1,
            tokens: HashMap::new(),
            revoked_subjects: HashSet::new(),
            token_scopes: HashMap::new(),
            audit: Vec::new(),
            dropped_audit_events: 0,
        }
    }

    pub fn issue(&mut self, req: &TokenRequest) -> Result<IssuedToken, &'static str> {
        if self.root.len() < MIN_ROOT_KEY_BYTES {
            return Err("root key must contain at least 32 bytes");
        }
        validate_subject(req.subject)?;
        validate_scopes(req.scopes)?;
        if self.revoked_subjects.contains(req.subject) {
            return Err("subject revoked");
        }
        if req.ttl_secs == 0 || req.ttl_secs > 3600 {
            return Err("ttl out of range");
        }
        let now = now_secs();
        self.gc_expired(now);
        if self.tokens.len() >= MAX_ACTIVE_TOKENS {
            return Err("token registry full");
        }

        let id = self.next_id;
        self.next_id = self.next_id.checked_add(1).ok_or("token id exhausted")?;
        let expires_at = now.checked_add(req.ttl_secs).ok_or("expiry overflow")?;

        let token = self.sign(id, req.subject, expires_at, req.scopes);

        self.tokens
            .insert(id, (req.subject.to_string(), expires_at, false));
        self.token_scopes.insert(
            id,
            req.scopes.iter().map(|scope| (*scope).to_owned()).collect(),
        );
        self.push_audit(AuditEvent::Issued {
            id,
            subject: req.subject.to_string(),
            ttl: req.ttl_secs,
        });

        Ok(IssuedToken {
            token,
            id,
            expires_at,
        })
    }

    pub fn verify(&mut self, token: &str) -> Result<Claims, &'static str> {
        if self.root.len() < 32 {
            return Err("root key must contain at least 32 bytes");
        }
        if token.len() > MAX_TOKEN_BYTES {
            return Err("token too large");
        }
        let (id, subject, expires_at, scopes) = self.parse(token)?;

        if now_secs() >= expires_at {
            return Err("expired");
        }

        if self.revoked_subjects.contains(&subject) {
            return Err("subject revoked");
        }

        if let Some((_, _, revoked)) = self.tokens.get(&id) {
            if *revoked {
                return Err("token revoked");
            }
        } else {
            return Err("unknown token");
        }

        self.push_audit(AuditEvent::Verified {
            id,
            subject: subject.clone(),
        });

        Ok(Claims {
            subject,
            scopes,
            expires_at,
        })
    }

    pub fn revoke_token(&mut self, id: u64) {
        let event = if let Some((subject, _, revoked)) = self.tokens.get_mut(&id) {
            if !*revoked {
                *revoked = true;
                Some(AuditEvent::Revoked {
                    id,
                    subject: subject.clone(),
                })
            } else {
                None
            }
        } else {
            None
        };
        if let Some(event) = event {
            self.push_audit(event);
        }
    }

    pub fn revoke_subject(&mut self, subject: &str) -> Result<(), &'static str> {
        validate_subject(subject)?;
        if !self.revoked_subjects.contains(subject)
            && self.revoked_subjects.len() >= MAX_REVOKED_SUBJECTS
        {
            return Err("revocation registry full");
        }
        self.revoked_subjects.insert(subject.to_string());
        let mut events = Vec::new();
        for (id, (sub, _, revoked)) in self.tokens.iter_mut() {
            if sub == subject && !*revoked {
                *revoked = true;
                events.push(AuditEvent::Revoked {
                    id: *id,
                    subject: sub.clone(),
                });
            }
        }
        for event in events {
            self.push_audit(event);
        }
        Ok(())
    }

    /// Number of tokens that are neither revoked nor expired.
    pub fn active_tokens(&self) -> usize {
        let now = now_secs();
        self.tokens
            .values()
            .filter(|(_, expires_at, revoked)| !*revoked && *expires_at > now)
            .count()
    }

    fn gc_expired(&mut self, now: u64) {
        let expired: Vec<u64> = self
            .tokens
            .iter()
            .filter_map(|(id, (_, expires_at, _))| (*expires_at <= now).then_some(*id))
            .collect();
        for id in expired {
            self.tokens.remove(&id);
            self.token_scopes.remove(&id);
        }
    }
    pub fn audit_log(&self) -> &[AuditEvent] {
        &self.audit
    }

    pub fn dropped_audit_events(&self) -> u64 {
        self.dropped_audit_events
    }

    fn push_audit(&mut self, event: AuditEvent) {
        if self.audit.len() >= MAX_AUDIT_EVENTS {
            let discard = MAX_AUDIT_EVENTS / 4;
            self.audit.drain(..discard);
            self.dropped_audit_events = self.dropped_audit_events.saturating_add(discard as u64);
        }
        self.audit.push(event);
    }

    fn sign(&self, id: u64, subject: &str, expires: u64, scopes: &[&str]) -> String {
        let mut mac = HmacSha256::new_from_slice(&self.root).expect("HMAC accepts any key length");
        update_mac(&mut mac, id, subject, expires, scopes);
        let bytes = mac.finalize().into_bytes();
        let mut signature = String::with_capacity(64);
        for byte in bytes {
            use std::fmt::Write;
            let _ = write!(&mut signature, "{byte:02x}");
        }
        format!("{id}.{expires}.{signature}")
    }

    fn parse(&self, token: &str) -> Result<(u64, String, u64, Vec<String>), &'static str> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err("token too large");
        }
        let mut parts = token.splitn(3, '.');
        let id_text = parts.next().ok_or("malformed")?;
        let expires_text = parts.next().ok_or("malformed")?;
        let mac = parts.next().ok_or("malformed")?;
        let id = parse_canonical_u64(id_text)
            .filter(|value| *value != 0)
            .ok_or("bad id")?;
        let expires = parse_canonical_u64(expires_text)
            .filter(|value| *value != 0)
            .ok_or("bad exp")?;

        // We need subject and scopes from stored data for full verify;
        // for this pure version we store them and re-check MAC on the known fields.
        if let Some((subject, exp, _)) = self.tokens.get(&id) {
            if *exp != expires {
                return Err("exp mismatch");
            }
            let scopes = self.token_scopes.get(&id).ok_or("unknown scopes")?;
            let mut verifier = HmacSha256::new_from_slice(&self.root).map_err(|_| "invalid key")?;
            update_mac(&mut verifier, id, subject, expires, scopes);
            let signature = decode_hex(mac).ok_or("malformed signature")?;
            verifier.verify_slice(&signature).map_err(|_| "bad mac")?;
            Ok((id, subject.clone(), expires, scopes.clone()))
        } else {
            Err("unknown")
        }
    }
}

fn parse_canonical_u64(value: &str) -> Option<u64> {
    if value.is_empty()
        || value.len() > 20
        || value.starts_with('0')
        || !value.bytes().all(|byte| byte.is_ascii_digit())
    {
        return None;
    }
    let parsed = value.parse::<u64>().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.root.zeroize();
    }
}

fn validate_subject(subject: &str) -> Result<(), &'static str> {
    if subject.is_empty() || subject.len() > MAX_SUBJECT_BYTES {
        return Err("subject length out of range");
    }
    if subject.trim() != subject || subject.chars().any(char::is_control) {
        return Err("subject contains whitespace padding or control characters");
    }
    Ok(())
}

fn validate_scopes(scopes: &[&str]) -> Result<(), &'static str> {
    if scopes.len() > MAX_SCOPE_COUNT {
        return Err("too many scopes");
    }
    let mut seen = HashSet::new();
    for scope in scopes {
        if scope.is_empty() || scope.len() > MAX_SCOPE_BYTES {
            return Err("scope length out of range");
        }
        if !scope
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":._/-".contains(&byte))
        {
            return Err("scope contains unsupported characters");
        }
        if !seen.insert(*scope) {
            return Err("duplicate scope");
        }
    }
    Ok(())
}
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn update_mac(
    mac: &mut HmacSha256,
    id: u64,
    subject: &str,
    expires: u64,
    scopes: &[impl AsRef<str>],
) {
    mac.update(b"vaultedge-token-v1\\0");
    mac.update(&id.to_be_bytes());
    mac.update(&expires.to_be_bytes());
    mac.update(&(subject.len() as u64).to_be_bytes());
    mac.update(subject.as_bytes());
    mac.update(&(scopes.len() as u64).to_be_bytes());
    for scope in scopes {
        let scope = scope.as_ref();
        mac.update(&(scope.len() as u64).to_be_bytes());
        mac.update(scope.as_bytes());
    }
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if input.len() != 64 || !input.is_ascii() {
        return None;
    }
    let mut out = Vec::with_capacity(32);
    let (pairs, remainder) = input.as_bytes().as_chunks::<2>();
    if !remainder.is_empty() {
        return None;
    }
    for pair in pairs {
        let hi = (pair[0] as char).to_digit(16)?;
        let lo = (pair[1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issue_and_verify() {
        let mut v = Vault::new(b"0123456789abcdef0123456789abcdef");
        let req = TokenRequest {
            subject: "svc",
            ttl_secs: 30,
            scopes: &["read"],
        };
        let issued = v.issue(&req).unwrap();
        let claims = v.verify(&issued.token).unwrap();
        assert_eq!(claims.subject, "svc");
        assert_eq!(claims.scopes, vec!["read"]);
    }

    #[test]
    fn revoked_subject_cannot_receive_new_tokens() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        vault.revoke_subject("svc").unwrap();
        let request = TokenRequest {
            subject: "svc",
            ttl_secs: 30,
            scopes: &["read"],
        };
        assert!(matches!(vault.issue(&request), Err("subject revoked")));
        assert!(vault.audit_log().is_empty());
    }

    #[test]
    fn token_decimal_fields_must_use_canonical_encoding() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        let issued = vault
            .issue(&TokenRequest {
                subject: "svc",
                ttl_secs: 30,
                scopes: &["read"],
            })
            .unwrap();
        let parts = issued.token.split('.').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        assert!(vault
            .verify(&format!("0{}.{}.{}", parts[0], parts[1], parts[2]))
            .is_err());
        assert!(vault
            .verify(&format!("{}.0{}.{}", parts[0], parts[1], parts[2]))
            .is_err());
        assert!(vault
            .verify(&format!("+{}.{}.{}", parts[0], parts[1], parts[2]))
            .is_err());
    }

    #[test]
    fn modified_signature_is_rejected() {
        let mut v = Vault::new(b"0123456789abcdef0123456789abcdef");
        let req = TokenRequest {
            subject: "svc",
            ttl_secs: 30,
            scopes: &["read"],
        };
        let issued = v.issue(&req).unwrap();
        let mut parts = issued
            .token
            .split('.')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let replacement = if parts[2].starts_with('0') { "1" } else { "0" };
        parts[2].replace_range(0..1, replacement);
        assert!(v.verify(&parts.join(".")).is_err());
    }

    #[test]
    fn subject_revocation_is_enforced() {
        let mut v = Vault::new(b"0123456789abcdef0123456789abcdef");
        let req = TokenRequest {
            subject: "svc",
            ttl_secs: 30,
            scopes: &[],
        };
        let issued = v.issue(&req).unwrap();
        v.revoke_subject("svc").unwrap();
        assert!(v.verify(&issued.token).is_err());
    }

    #[test]
    fn revoke_works() {
        let mut v = Vault::new(b"0123456789abcdef0123456789abcdef");
        let req = TokenRequest {
            subject: "svc",
            ttl_secs: 30,
            scopes: &[],
        };
        let issued = v.issue(&req).unwrap();
        v.revoke_token(issued.id);
        assert!(v.verify(&issued.token).is_err());
    }
    #[test]
    fn rejects_invalid_subject_and_scope_claims() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        let long_subject = "x".repeat(MAX_SUBJECT_BYTES + 1);
        let subjects = ["", " svc", "svc ", "svc\n", long_subject.as_str()];
        for subject in subjects {
            let request = TokenRequest {
                subject,
                ttl_secs: 30,
                scopes: &[],
            };
            assert!(
                vault.issue(&request).is_err(),
                "accepted subject {subject:?}"
            );
        }
        let duplicate_scopes = ["read", "read"];
        let invalid_scopes = ["bad scope"];
        let long_scope_value = "x".repeat(MAX_SCOPE_BYTES + 1);
        let long_scope = [long_scope_value.as_str()];
        for scopes in [&duplicate_scopes[..], &invalid_scopes[..], &long_scope[..]] {
            let request = TokenRequest {
                subject: "svc",
                ttl_secs: 30,
                scopes,
            };
            assert!(vault.issue(&request).is_err());
        }
    }

    #[test]
    fn rejects_oversized_token_before_parsing() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        assert!(matches!(
            vault.verify(&"x".repeat(MAX_TOKEN_BYTES + 1)),
            Err("token too large")
        ));
    }

    #[test]
    fn active_token_count_excludes_revoked_and_expired_tokens() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        let request = TokenRequest {
            subject: "svc",
            ttl_secs: 30,
            scopes: &[],
        };
        let issued = vault.issue(&request).unwrap();
        assert_eq!(vault.active_tokens(), 1);

        vault.revoke_token(issued.id);
        assert_eq!(vault.active_tokens(), 0);

        vault.tokens.insert(99, ("old".into(), 0, false));
        vault.token_scopes.insert(99, Vec::new());
        assert_eq!(vault.active_tokens(), 0);
    }

    #[test]
    fn reports_rolling_audit_drops() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        for _ in 0..(MAX_AUDIT_EVENTS + 1) {
            vault.push_audit(AuditEvent::Verified {
                id: 1,
                subject: "svc".into(),
            });
        }
        assert!(vault.audit_log().len() <= MAX_AUDIT_EVENTS);
        assert_eq!(vault.dropped_audit_events(), (MAX_AUDIT_EVENTS / 4) as u64);
    }
    #[test]
    fn expired_tokens_are_reclaimed_before_new_issues() {
        let mut vault = Vault::new(b"0123456789abcdef0123456789abcdef");
        vault.tokens.insert(7, ("old".into(), 1, false));
        vault.token_scopes.insert(7, vec!["read".into()]);
        vault.gc_expired(2);
        assert_eq!(vault.active_tokens(), 0);
        assert!(!vault.token_scopes.contains_key(&7));
    }
}
