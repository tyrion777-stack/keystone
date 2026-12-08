use std::path::Path;

use aes_gcm::{
    Aes256Gcm, Key, Nonce,
    aead::{Aead, KeyInit},
};
use argon2::Argon2;
use ed25519_dalek::{Signature, Signer, SigningKey};
use rand::{RngCore, rngs::OsRng};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret};

use crate::error::KeystoneError;
use crate::key::PublicKey;

const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;

/// A Keystone identity. The signing_key is the private half — never share it.
/// The public key (verifying_key) is your permanent, portable identity on the network.
pub struct Identity {
    signing_key: SigningKey,
    x25519_secret: StaticSecret,
}

/// A message with a cryptographic proof of authorship.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedMessage {
    /// Hex-encoded public key of the author.
    pub author: String,
    /// The raw content that was signed.
    pub content: String,
    /// Blake3 hash of the content — tamper-proof content address.
    pub content_hash: String,
    /// Hex-encoded signature. New form: over `signing_preimage(kind, content)`. Old form:
    /// over the UTF-8 bytes of `content_hash` alone.
    pub signature: String,
}

/// The first bytes of everything a Keystone key signs in the domain-separated form.
pub const SIGNING_DOMAIN: &str = "keystone/v1/";

/// What a signature is for. It is part of the signed bytes, so a signature made for one kind
/// never verifies as another, whatever the content says.
///
/// The list is closed: there is no generic kind. The wire name of each (`as_str`) is lowercase
/// ASCII letters and `-`, starting with a letter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SignatureKind {
    /// Signing in at a site (`sign_in`).
    SignIn,
    /// A service's signed request (`request::ServiceRequest`).
    Request,
    /// A person's approval of a request (`request::VerifiedRequest::approve`).
    Approval,
    /// Pairing a device: the new device's claim and the existing device's confirmation
    /// (`pair`).
    Pair,
    /// Reserved: offering a file.
    FileOffer,
    /// Reserved: granting access.
    Grant,
    /// A key signing itself out of use (`follow::create_revocation`).
    Revocation,
    /// A follow record (`follow::create_follow`).
    Follow,
}

impl SignatureKind {
    /// Every kind, in a fixed order.
    pub const ALL: [SignatureKind; 8] = [
        SignatureKind::SignIn,
        SignatureKind::Request,
        SignatureKind::Approval,
        SignatureKind::Pair,
        SignatureKind::FileOffer,
        SignatureKind::Grant,
        SignatureKind::Revocation,
        SignatureKind::Follow,
    ];

    /// The name that goes into the signed bytes.
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureKind::SignIn => "signin",
            SignatureKind::Request => "request",
            SignatureKind::Approval => "approval",
            SignatureKind::Pair => "pair",
            SignatureKind::FileOffer => "file-offer",
            SignatureKind::Grant => "grant",
            SignatureKind::Revocation => "revocation",
            SignatureKind::Follow => "follow",
        }
    }

    /// The kind with this exact name, if there is one. Nothing else is accepted: no other
    /// letter case, no surrounding space.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

impl std::fmt::Display for SignatureKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Whether a verifier still takes signatures in the old form, made over the content hash
/// alone with no kind. Old-form signatures can be replayed across kinds, so `Accept` is only
/// for the changeover; see the changelog for when it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Legacy {
    /// Take the domain-separated form, and the old form too.
    Accept,
    /// Take the domain-separated form only.
    Reject,
}

/// Which form a verified signature was in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureForm {
    /// Over `signing_preimage(kind, content)`.
    Domain,
    /// Over the content hash alone. Only ever returned under `Legacy::Accept`.
    Legacy,
}

impl SignatureForm {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignatureForm::Domain => "domain",
            SignatureForm::Legacy => "legacy",
        }
    }
}

/// Lowercase hex of the Blake3 hash of the content's UTF-8 bytes: 64 ASCII bytes.
fn content_hash_hex(content: &str) -> String {
    blake3::hash(content.as_bytes()).to_hex().to_string()
}

/// `"keystone/v1/" || kind || 0x00 || hash_hex`.
fn preimage_of_hash(kind: SignatureKind, hash_hex: &str) -> Vec<u8> {
    let kind = kind.as_str();
    let mut preimage = Vec::with_capacity(SIGNING_DOMAIN.len() + kind.len() + 1 + hash_hex.len());
    preimage.extend_from_slice(SIGNING_DOMAIN.as_bytes());
    preimage.extend_from_slice(kind.as_bytes());
    preimage.push(0);
    preimage.extend_from_slice(hash_hex.as_bytes());
    preimage
}

/// The bytes a key signs for `content` of this `kind`:
///
/// ```text
/// "keystone/v1/" || kind || 0x00 || lowercase_hex(blake3(utf8(content)))
/// ```
///
/// Ed25519 signs these bytes; P-256 signs them with ECDSA and SHA-256 (low-S, 64-byte
/// `r || s`).
///
/// The preimage holds a zero byte, which ends the kind: no kind name can run on into the hash.
/// A signer must therefore take raw bytes. One that takes text, or a C string, may stop at the
/// zero byte or change it, and its signatures will not verify.
pub fn signing_preimage(kind: SignatureKind, content: &str) -> Vec<u8> {
    preimage_of_hash(kind, &content_hash_hex(content))
}

/// The WebAuthn challenge that ties a passkey signature to `content` of this `kind`: the
/// Blake3 hash of `signing_preimage(kind, content)`, 32 raw bytes. A passkey signs its own
/// structure, not Keystone's preimage, so the kind goes into the challenge instead.
pub fn passkey_challenge(kind: SignatureKind, content: &str) -> [u8; 32] {
    *blake3::hash(&signing_preimage(kind, content)).as_bytes()
}

impl Identity {
    /// Generate a brand new keypair using OS-level randomness.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate(&mut OsRng);
        let x25519_secret = StaticSecret::random_from_rng(OsRng);
        Self {
            signing_key,
            x25519_secret,
        }
    }

    /// Restore an identity from a previously exported private key (hex string).
    pub fn from_private_key_hex(hex_str: &str) -> Result<Self, KeystoneError> {
        let bytes = hex::decode(hex_str)?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| KeystoneError::InvalidPrivateKey("must be 32 bytes".into()))?;
        let signing_key = SigningKey::from_bytes(&arr);
        let x25519_secret = derive_x25519(&arr);
        Ok(Self {
            signing_key,
            x25519_secret,
        })
    }

    /// The public key as a hex string — this is your Keystone identity.
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().to_bytes())
    }

    /// The public key with its algorithm, for display (`ed25519:…`) or comparison.
    pub fn public_key(&self) -> PublicKey {
        PublicKey::Ed25519(self.signing_key.verifying_key())
    }

    /// Export the private key as hex for secure backup.
    /// Treat this like a password — whoever has it controls the identity.
    pub fn private_key_hex(&self) -> String {
        hex::encode(self.signing_key.to_bytes())
    }

    /// The X25519 public key — share this so others can encrypt content for you.
    pub fn x25519_public_key(&self) -> X25519PublicKey {
        X25519PublicKey::from(&self.x25519_secret)
    }

    /// The X25519 static secret — used to decrypt content encrypted to this identity.
    pub fn x25519_secret(&self) -> &StaticSecret {
        &self.x25519_secret
    }

    /// Save the identity to disk, locked with a password.
    /// The file is useless without the password — safe to store anywhere.
    /// Plaintext format: ed25519_private(32) || x25519_private(32) = 64 bytes.
    pub fn save_encrypted<P: AsRef<Path>>(
        &self,
        path: P,
        password: &str,
    ) -> Result<(), KeystoneError> {
        let mut salt = [0u8; SALT_LEN];
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut salt);
        OsRng.fill_bytes(&mut nonce);

        let mut plaintext = [0u8; 64];
        plaintext[..32].copy_from_slice(self.signing_key.to_bytes().as_ref());
        plaintext[32..].copy_from_slice(self.x25519_secret.as_bytes());

        let mut enc_key = [0u8; 32];
        Argon2::default()
            .hash_password_into(password.as_bytes(), &salt, &mut enc_key)
            .map_err(|e| KeystoneError::KeyStorage(e.to_string()))?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&enc_key));
        let ciphertext = cipher
            .encrypt(Nonce::from_slice(&nonce), plaintext.as_ref())
            .map_err(|e| KeystoneError::KeyStorage(e.to_string()))?;

        let mut blob = Vec::with_capacity(SALT_LEN + NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(&salt);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&ciphertext);

        std::fs::write(path, blob).map_err(|e| KeystoneError::KeyStorage(e.to_string()))
    }

    /// Load an identity from a previously saved encrypted file.
    /// Handles both the old format (32-byte plaintext, ed25519 only) and the
    /// new format (64-byte plaintext, ed25519 || x25519). Old files derive the
    /// X25519 key from the Ed25519 seed so behaviour is unchanged for existing users.
    pub fn load_encrypted<P: AsRef<Path>>(path: P, password: &str) -> Result<Self, KeystoneError> {
        let blob = std::fs::read(path).map_err(|e| KeystoneError::KeyStorage(e.to_string()))?;

        if blob.len() < SALT_LEN + NONCE_LEN + 1 {
            return Err(KeystoneError::KeyStorage(
                "file is too short or corrupted".into(),
            ));
        }

        let salt = &blob[..SALT_LEN];
        let nonce = &blob[SALT_LEN..SALT_LEN + NONCE_LEN];
        let ciphertext = &blob[SALT_LEN + NONCE_LEN..];

        let mut enc_key = [0u8; 32];
        Argon2::default()
            .hash_password_into(password.as_bytes(), salt, &mut enc_key)
            .map_err(|e| KeystoneError::KeyStorage(e.to_string()))?;

        let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&enc_key));
        let plaintext = cipher
            .decrypt(Nonce::from_slice(nonce), ciphertext)
            .map_err(|_| KeystoneError::KeyStorage("wrong password or corrupted file".into()))?;

        let (ed_arr, x_secret) = match plaintext.len() {
            32 => {
                let arr: [u8; 32] = plaintext.try_into().unwrap();
                let x = derive_x25519(&arr);
                (arr, x)
            }
            64 => {
                let ed_arr: [u8; 32] = plaintext[..32].try_into().unwrap();
                let x_arr: [u8; 32] = plaintext[32..].try_into().unwrap();
                (ed_arr, StaticSecret::from(x_arr))
            }
            _ => {
                return Err(KeystoneError::KeyStorage(
                    "invalid key length in file".into(),
                ));
            }
        };

        Ok(Self {
            signing_key: SigningKey::from_bytes(&ed_arr),
            x25519_secret: x_secret,
        })
    }

    /// Sign `content` as a message of this `kind`: the signature covers
    /// `signing_preimage(kind, content)`, so it verifies as this kind and no other.
    /// The content hash stays the content's permanent address.
    pub fn sign_as(&self, kind: SignatureKind, content: &str) -> SignedMessage {
        let hash_hex = content_hash_hex(content);
        let signature: Signature = self.signing_key.sign(&preimage_of_hash(kind, &hash_hex));

        SignedMessage {
            author: self.public_key_hex(),
            content: content.to_string(),
            content_hash: hash_hex,
            signature: hex::encode(signature.to_bytes()),
        }
    }

    /// Sign a string message in the old form: over the Blake3 hex of the content alone, with
    /// no kind. Such a signature can be replayed as any message type its content parses as.
    /// Kept, with its bytes unchanged, for verifiers that have not moved yet.
    #[deprecated(note = "no domain separation; use sign_as")]
    pub fn sign(&self, content: &str) -> SignedMessage {
        let hash_hex = content_hash_hex(content);

        let signature: Signature = self.signing_key.sign(hash_hex.as_bytes());

        SignedMessage {
            author: self.public_key_hex(),
            content: content.to_string(),
            content_hash: hash_hex,
            signature: hex::encode(signature.to_bytes()),
        }
    }
}

/// Deterministically derive an X25519 static secret from an Ed25519 private seed.
/// Uses SHA-512 of the seed and clamps the first 32 bytes — the same scalar
/// derivation Ed25519 uses internally, so the two keys share a common root.
fn derive_x25519(ed25519_seed: &[u8; 32]) -> StaticSecret {
    let hash = Sha512::digest(ed25519_seed);
    let mut scalar = [0u8; 32];
    scalar.copy_from_slice(&hash[..32]);
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    StaticSecret::from(scalar)
}

impl SignedMessage {
    /// Verify this message as a message of `kind`, against its claimed author. The verifier
    /// names the kind; it is never read from the message.
    ///
    /// The author's key type comes from its wire form: bare hex is Ed25519, `p256:` is P-256.
    ///
    /// 1. The content hash is recomputed and compared with the stored one.
    /// 2. The signature is tried over `signing_preimage(kind, content)`: `SignatureForm::Domain`.
    /// 3. Failing that, and only under `Legacy::Accept`, it is tried in the old form, over the
    ///    hash alone: `SignatureForm::Legacy`.
    /// 4. Anything else is `InvalidSignature`, including an old-form signature under
    ///    `Legacy::Reject`.
    pub fn verify_as(
        &self,
        kind: SignatureKind,
        legacy: Legacy,
    ) -> Result<SignatureForm, KeystoneError> {
        let author = PublicKey::from_wire(&self.author)?;

        let recomputed_hex = content_hash_hex(&self.content);
        if recomputed_hex != self.content_hash {
            return Err(KeystoneError::InvalidSignature);
        }

        let preimage = preimage_of_hash(kind, &recomputed_hex);
        match author.verify(&preimage, &self.signature) {
            Ok(()) => return Ok(SignatureForm::Domain),
            // Not a signature over the domain preimage: it may still be an old-form one.
            Err(KeystoneError::InvalidSignature) => {}
            // Not a signature at all (bad hex): the same answer under either setting.
            Err(other) => return Err(other),
        }
        match legacy {
            Legacy::Accept => author
                .verify(recomputed_hex.as_bytes(), &self.signature)
                .map(|()| SignatureForm::Legacy),
            Legacy::Reject => Err(KeystoneError::InvalidSignature),
        }
    }

    /// Verify this message's signature in the old form only, against its claimed author.
    /// It says nothing about what kind of message this is: any content that parses as another
    /// message type passes as that type. Its behaviour is unchanged.
    /// Returns Ok(()) if authentic, Err if tampered or forged.
    #[deprecated(note = "use verify_as")]
    pub fn verify(&self) -> Result<(), KeystoneError> {
        let author = PublicKey::from_wire(&self.author)?;

        // Re-derive the content hash and confirm it matches the stored hash
        let recomputed_hex = content_hash_hex(&self.content);
        if recomputed_hex != self.content_hash {
            return Err(KeystoneError::InvalidSignature);
        }

        author.verify(self.content_hash.as_bytes(), &self.signature)
    }

    /// Serialize to JSON — this is what you'd send over the wire.
    pub fn to_json(&self) -> Result<String, KeystoneError> {
        Ok(serde_json::to_string_pretty(self)?)
    }

    /// Deserialize from JSON — what a receiving node does.
    pub fn from_json(json: &str) -> Result<Self, KeystoneError> {
        Ok(serde_json::from_str(json)?)
    }
}

#[cfg(test)]
// These tests pin the old form, which stays in the crate deprecated.
#[allow(deprecated)]
mod tests {
    use super::*;

    #[test]
    fn generate_identity_has_keys() {
        let id = Identity::generate();
        assert_eq!(id.public_key_hex().len(), 64); // 32 bytes = 64 hex chars
        assert_eq!(id.private_key_hex().len(), 64);
    }

    #[test]
    fn sign_and_verify_succeeds() {
        let id = Identity::generate();
        let msg = id.sign("hello keystone");
        assert!(msg.verify().is_ok());
    }

    #[test]
    fn tampered_content_fails_verification() {
        let id = Identity::generate();
        let mut msg = id.sign("hello keystone");
        msg.content = "hello TAMPERED".to_string();
        assert!(msg.verify().is_err());
    }

    #[test]
    fn wrong_signature_fails_verification() {
        let id1 = Identity::generate();
        let id2 = Identity::generate();
        let mut msg = id1.sign("hello keystone");
        // Swap the signature with one from a different identity
        let other = id2.sign("hello keystone");
        msg.signature = other.signature;
        assert!(msg.verify().is_err());
    }

    #[test]
    fn identity_survives_export_import() {
        let id = Identity::generate();
        let pubkey = id.public_key_hex();
        let privkey = id.private_key_hex();

        let restored = Identity::from_private_key_hex(&privkey).unwrap();
        assert_eq!(restored.public_key_hex(), pubkey);

        // Messages signed by restored key verify correctly
        let msg = restored.sign("restored identity works");
        assert!(msg.verify().is_ok());
    }

    #[test]
    fn signed_message_roundtrips_json() {
        let id = Identity::generate();
        let msg = id.sign("content that will travel over the wire");
        let json = msg.to_json().unwrap();
        let restored = SignedMessage::from_json(&json).unwrap();
        assert!(restored.verify().is_ok());
    }

    #[test]
    fn shared_test_vectors() {
        let file: serde_json::Value =
            serde_json::from_str(include_str!("../../test-vectors/signed_message.json")).unwrap();
        for case in file["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let msg: SignedMessage = serde_json::from_value(case["message"].clone()).unwrap();
            let expected = case["valid"].as_bool().unwrap();
            assert_eq!(msg.verify().is_ok(), expected, "vector {name}");
        }
    }

    #[test]
    fn encrypted_save_and_load_restores_identity() {
        let id = Identity::generate();
        let path = std::env::temp_dir().join("keystone_test_key.bin");

        id.save_encrypted(&path, "my-secret-password").unwrap();
        let restored = Identity::load_encrypted(&path, "my-secret-password").unwrap();

        assert_eq!(id.public_key_hex(), restored.public_key_hex());
        let msg = restored.sign("still me");
        assert!(msg.verify().is_ok());

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn wrong_password_fails_to_load() {
        let id = Identity::generate();
        let path = std::env::temp_dir().join("keystone_test_key_wrong.bin");

        id.save_encrypted(&path, "correct-password").unwrap();
        let result = Identity::load_encrypted(&path, "wrong-password");

        assert!(result.is_err());
        std::fs::remove_file(&path).ok();
    }
}
