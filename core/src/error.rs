use thiserror::Error;

/// More kinds of error may be added in any release, so a `match` on this needs a `_` arm.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum KeystoneError {
    #[error("Invalid signature")]
    InvalidSignature,

    #[error("Unsupported key algorithm: {0}")]
    UnsupportedAlgorithm(String),

    #[error("Service request check failed: {0}")]
    Request(String),

    #[error("Pairing check failed: {0}")]
    Pairing(String),

    #[error("Passkey check failed: {0}")]
    WebAuthn(String),

    #[error("Invalid public key: {0}")]
    InvalidPublicKey(String),

    #[error("Invalid private key: {0}")]
    InvalidPrivateKey(String),

    #[error("Hex decode error: {0}")]
    HexDecode(#[from] hex::FromHexError),

    #[error("Serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("Key storage error: {0}")]
    KeyStorage(String),

    #[error("Invalid content hash: {0}")]
    InvalidHash(String),

    #[error("Invalid chunk parameter: {0}")]
    InvalidChunk(String),
}
