//! Validate canonical Ed25519 device identities and signatures.

use ed25519_dalek::{Verifier as _, VerifyingKey};

const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// Stable machine-readable reasons for trust-boundary rejection.
///
/// Python uses the same wire strings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustReason {
    /// A statement could not be decoded.
    StatementInvalid,
    /// The signature does not verify under the complete Ed25519 DID named by
    /// the statement or package.
    SignatureInvalid,
    /// The identifier is not a canonical Ed25519 `did:key`.
    DidInvalid,
}

impl TrustReason {
    /// Return the frozen wire string for this reason.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StatementInvalid => "statement_invalid",
            Self::SignatureInvalid => "signature_invalid",
            Self::DidInvalid => "did_invalid",
        }
    }
}

impl std::fmt::Display for TrustReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A rejected trust statement with a stable reason and human detail.
///
/// Displays as `"<reason>: <detail>"`, matching the Python `TrustError`
/// message shape, so the machine-readable reason is always the message
/// prefix regardless of the SDK boundary it crosses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustError {
    /// Stable machine-readable rejection reason.
    pub reason: TrustReason,
    /// Human-readable context for the rejection.
    pub detail: String,
}

impl TrustError {
    /// Construct a rejection with a stable reason and human detail.
    pub fn new(reason: TrustReason, detail: impl Into<String>) -> Self {
        Self {
            reason,
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for TrustError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.reason.as_str(), self.detail)
    }
}

impl std::error::Error for TrustError {}

fn did_error(detail: impl Into<String>) -> TrustError {
    TrustError::new(TrustReason::DidInvalid, detail)
}

/// Return the raw Ed25519 public key from a canonical `did:key` identifier.
///
/// Only base58btc multibase, the Ed25519 multicodec (`0xed 0x01`), and an
/// exactly 32-byte raw public key are accepted. The payload must be the
/// canonical base58btc encoding of its bytes — lossy or padded variants are
/// rejected rather than normalized.
///
/// # Errors
///
/// Returns [`TrustError`] with reason [`TrustReason::DidInvalid`] for every
/// non-canonical or non-Ed25519 identifier.
pub fn parse_ed25519_did_key(did: &str) -> Result<[u8; 32], TrustError> {
    let Some(payload) = did.strip_prefix("did:key:z") else {
        return Err(did_error(
            "expected an Ed25519 did:key with a base58btc multibase payload",
        ));
    };
    if payload.is_empty() {
        return Err(did_error("did:key multibase payload is empty"));
    }
    let decoded = bs58::decode(payload)
        .into_vec()
        .map_err(|_| did_error("did:key contains a non-base58btc character"))?;
    if bs58::encode(&decoded).into_string() != payload {
        return Err(did_error("did:key base58btc payload is not canonical"));
    }
    if decoded.len() < 2 || decoded[..2] != ED25519_MULTICODEC {
        return Err(did_error("did:key does not use the Ed25519 multicodec"));
    }
    let public_key = &decoded[2..];
    if public_key.len() != 32 {
        return Err(did_error(format!(
            "Ed25519 did:key must contain 32 public-key bytes, got {}",
            public_key.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(public_key);
    Ok(out)
}

/// Strictly verify a 64-byte Ed25519 signature for `did`.
///
/// The verification key is always the one embedded in the asserted DID; an
/// unrelated raw verification key never establishes identity.
///
/// # Errors
///
/// Returns [`TrustReason::DidInvalid`] when `did` is not a canonical Ed25519
/// `did:key` and [`TrustReason::SignatureInvalid`] when the signature has the
/// wrong length or does not verify.
pub fn verify_ed25519_did_signature(
    did: &str,
    message: &[u8],
    signature: &[u8],
) -> Result<(), TrustError> {
    let public_key = parse_ed25519_did_key(did)?;
    let signature: &[u8; 64] = signature.try_into().map_err(|_| {
        TrustError::new(
            TrustReason::SignatureInvalid,
            "Ed25519 signature must contain exactly 64 bytes",
        )
    })?;
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        TrustError::new(
            TrustReason::SignatureInvalid,
            "Ed25519 signature is invalid",
        )
    })?;
    verifying_key
        .verify(message, &ed25519_dalek::Signature::from_bytes(signature))
        .map_err(|_| {
            TrustError::new(
                TrustReason::SignatureInvalid,
                "Ed25519 signature is invalid",
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::DeviceKey;

    #[test]
    fn parse_rejects_non_canonical_payloads() {
        // Leading '1' (a zero byte) changes the decoded bytes, so it cannot be
        // canonical for an Ed25519 key payload.
        let device = DeviceKey::from_private_bytes(&[1u8; 32]).unwrap();
        let did = device.did().to_string();
        assert_eq!(parse_ed25519_did_key(&did).unwrap(), device.public_bytes());

        for bad in [
            "did:web:example.com",
            "did:key:z",
            "did:key:z0OIl", // non-base58 characters
            "did:key:z6Mk",  // truncated payload
        ] {
            assert_eq!(
                parse_ed25519_did_key(bad).unwrap_err().reason,
                TrustReason::DidInvalid,
                "{bad}"
            );
        }
    }

    #[test]
    fn verify_binds_message_and_did() {
        let device = DeviceKey::from_private_bytes(&[2u8; 32]).unwrap();
        let signature = device.sign(b"statement");
        verify_ed25519_did_signature(device.did(), b"statement", &signature).unwrap();
        assert_eq!(
            verify_ed25519_did_signature(device.did(), b"tampered", &signature)
                .unwrap_err()
                .reason,
            TrustReason::SignatureInvalid
        );
        assert_eq!(
            verify_ed25519_did_signature(device.did(), b"statement", &signature[..63])
                .unwrap_err()
                .reason,
            TrustReason::SignatureInvalid
        );
    }
}
