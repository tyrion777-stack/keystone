use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::{
    error::KeystoneError,
    identity::{Identity, Legacy, SignatureKind, SignedMessage},
};

/// Bound on a revocation record's content, checked before parsing.
const MAX_REVOCATION_LEN: usize = 4096;

/// The semantic payload inside a follow record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FollowPayload {
    pub follower: String, // public key hex of who is following
    pub followee: String, // public key hex of who is being followed
    pub timestamp: u64,   // unix seconds
}

/// A follow record is a signed message whose content is a FollowPayload, signed as
/// `SignatureKind::Follow`.
pub type FollowRecord = SignedMessage;

/// Create and sign a follow relationship.
pub fn create_follow(identity: &Identity, followee_pubkey: &str) -> FollowRecord {
    let payload = FollowPayload {
        follower: identity.public_key_hex(),
        followee: followee_pubkey.to_string(),
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    identity.sign_as(
        SignatureKind::Follow,
        &serde_json::to_string(&payload).unwrap(),
    )
}

/// The payload inside a revocation record.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationPayload {
    pub revoked_key: String, // public key hex being revoked
    pub reason: String,
    pub timestamp: u64,
}

/// A revocation record is a SignedMessage whose content is a RevocationPayload, signed as
/// `SignatureKind::Revocation`.
/// The key holder signs their own key out of existence — proves they authorized it.
pub type RevocationRecord = SignedMessage;

/// Sign a revocation for your own key.
pub fn create_revocation(identity: &Identity, reason: &str) -> RevocationRecord {
    let payload = RevocationPayload {
        revoked_key: identity.public_key_hex(),
        reason: reason.to_string(),
        timestamp: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    };
    identity.sign_as(
        SignatureKind::Revocation,
        &serde_json::to_string(&payload).unwrap(),
    )
}

/// Check a revocation record: it is signed as a revocation, and by the very key it revokes.
/// A follow record, or anything else that key signed, does not pass as a revocation.
///
/// `legacy` says whether a record signed in the old form, with no kind, is still taken.
/// Revocations already published are in the old form, and refusing them would bring revoked
/// keys back, so verifiers of revocations pass `Legacy::Accept` for good.
pub fn verify_revocation(
    record: &RevocationRecord,
    legacy: Legacy,
) -> Result<RevocationPayload, KeystoneError> {
    if record.content.len() > MAX_REVOCATION_LEN {
        return Err(KeystoneError::Request("revocation is too long".into()));
    }
    record.verify_as(SignatureKind::Revocation, legacy)?;
    let payload: RevocationPayload = serde_json::from_str(&record.content)?;
    if payload.revoked_key != record.author {
        return Err(KeystoneError::Request(
            "a key can only revoke itself".into(),
        ));
    }
    Ok(payload)
}

/// DHT key format for revocation records.
pub fn revocation_dht_key(pubkey_hex: &str) -> String {
    format!("revoked:{pubkey_hex}")
}

/// In-memory store for follow records. Week 4 will persist this to disk.
#[derive(Default)]
pub struct FollowStore {
    records: Vec<FollowRecord>,
}

impl FollowStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add a follow record — verifies it is signed as a follow before accepting it.
    ///
    /// `legacy` says whether a record signed in the old form, with no kind, is still taken.
    pub fn add(&mut self, record: FollowRecord, legacy: Legacy) -> Result<(), KeystoneError> {
        record.verify_as(SignatureKind::Follow, legacy)?;
        self.records.push(record);
        Ok(())
    }

    pub fn all(&self) -> &[FollowRecord] {
        &self.records
    }

    pub fn len(&self) -> usize {
        self.records.len()
    }

    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_signature_verifies() {
        let identity = Identity::generate();
        let record = create_revocation(&identity, "test revocation");
        let payload = verify_revocation(&record, Legacy::Reject).unwrap();
        assert_eq!(payload.revoked_key, identity.public_key_hex());
    }

    #[test]
    fn revocation_payload_contains_correct_key() {
        let identity = Identity::generate();
        let record = create_revocation(&identity, "compromised");
        let payload: RevocationPayload = serde_json::from_str(&record.content).unwrap();
        assert_eq!(payload.revoked_key, identity.public_key_hex());
        assert_eq!(payload.reason, "compromised");
    }

    #[test]
    fn tampered_revocation_fails_verification() {
        let identity = Identity::generate();
        let mut record = create_revocation(&identity, "legit");
        // Swap in a different key's signature
        let other = Identity::generate();
        record.author = other.public_key_hex();
        assert!(verify_revocation(&record, Legacy::Accept).is_err());
    }

    #[test]
    fn revocation_dht_key_has_correct_format() {
        let key = revocation_dht_key("abc123");
        assert_eq!(key, "revoked:abc123");
    }
}
