pub mod content;
pub mod encryption;
pub mod error;
pub mod follow;
pub mod identity;
pub mod key;
#[cfg(feature = "network")]
pub mod network;
pub mod pair;
pub mod protocol;
pub mod request;
pub mod sign_in;
pub mod webauthn;

pub use error::KeystoneError;
pub use follow::{
    RevocationPayload, RevocationRecord, create_revocation, revocation_dht_key, verify_revocation,
};
pub use identity::{
    Identity, Legacy, SIGNING_DOMAIN, SignatureForm, SignatureKind, SignedMessage,
    passkey_challenge, signing_preimage,
};
pub use key::{Algorithm, PublicKey, key_fingerprint};
pub use pair::{
    DeviceAdded, IssuedPairing, PairConfirmed, PairExpected, PairIssue, PairRefusal, PairState,
    PairingSession, VerifiedPairClaim, open_pair_envelope, pair_code, pair_confirm_content,
    pair_content, seal_pair_claim, verify_pair_claim, verify_pair_confirm,
};
pub use request::{Purpose, ServiceRequest, VerifiedApproval, VerifiedRequest, verify_approval};
pub use sign_in::{SIGN_IN_MAX_AGE_SECS, SIGN_IN_MAX_SKEW_SECS, sign_in_content, verify_sign_in};
pub use webauthn::{
    VerifiedPasskey, WebAuthnAssertion, WebAuthnExpectations, WebAuthnRegistration,
};
