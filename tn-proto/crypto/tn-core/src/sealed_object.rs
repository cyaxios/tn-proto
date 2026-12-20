//! Shared envelope fields and signature checks for objects and signed registers.
use std::collections::BTreeMap;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{Map, Value};

use crate::chain::{compute_row_hash, GroupInput, RowHashInput};
use crate::signing::signature_from_b64;
use crate::{DeviceKey, Error, Result};

/// Envelope keys reserved for signed metadata.
pub const ENVELOPE_RESERVED: [&str; 9] = [
    "device_identity",
    "timestamp",
    "event_id",
    "event_type",
    "level",
    "sequence",
    "prev_hash",
    "row_hash",
    "signature",
];

/// Ciphertext and authenticated field tokens.
#[derive(Debug, Clone)]
pub struct GroupBlock {
    /// Raw ciphertext bytes (base64-decoded from the wire).
    pub ciphertext: Vec<u8>,
    /// Field-name → HMAC index token, as carried on the wire.
    pub field_hashes: BTreeMap<String, String>,
}

/// Outcome of [`verify_sealed`]: which of the two integrity checks
/// passed. Mirrors Python's `valid` dict (`{"signature": …,
/// "row_hash": …}`).
#[derive(Debug, Clone, Copy, Default)]
pub struct SealedValid {
    /// The envelope's `signature` verifies over its `row_hash` bytes
    /// under its `device_identity`.
    pub signature: bool,
    /// The `row_hash` recomputes from the envelope's own contents.
    pub row_hash: bool,
}

fn malformed(reason: impl Into<String>) -> Error {
    Error::Malformed {
        kind: "sealed object",
        reason: reason.into(),
    }
}

/// Decode the ciphertext and field tokens of each encrypted group.
pub fn extract_group_blocks(env: &Map<String, Value>) -> Result<BTreeMap<String, GroupBlock>> {
    let mut blocks: BTreeMap<String, GroupBlock> = BTreeMap::new();
    for (k, v) in env {
        let Some(obj) = v.as_object() else { continue };
        if !obj.contains_key("ciphertext") {
            continue;
        }
        let ct_b64 = obj.get("ciphertext").and_then(Value::as_str);
        let ciphertext = ct_b64
            .and_then(|s| STANDARD.decode(s).ok())
            .ok_or_else(|| malformed(format!("group block {k:?} has undecodable ciphertext")))?;
        let mut field_hashes: BTreeMap<String, String> = BTreeMap::new();
        if let Some(fh) = obj.get("field_hashes").and_then(Value::as_object) {
            for (fname, ftok) in fh {
                let tok = ftok.as_str().ok_or_else(|| {
                    malformed(format!(
                        "group block {k:?} has a non-string field hash for {fname:?}"
                    ))
                })?;
                field_hashes.insert(fname.clone(), tok.to_string());
            }
        }
        blocks.insert(
            k.clone(),
            GroupBlock {
                ciphertext,
                field_hashes,
            },
        );
    }
    Ok(blocks)
}

/// Recompute the row hash and verify the signature over its declared value.
pub fn verify_sealed(
    env: &Map<String, Value>,
    blocks: &BTreeMap<String, GroupBlock>,
) -> SealedValid {
    let mut public_out: BTreeMap<String, Value> = BTreeMap::new();
    for (k, v) in env {
        if ENVELOPE_RESERVED.contains(&k.as_str()) || blocks.contains_key(k) {
            continue;
        }
        public_out.insert(k.clone(), v.clone());
    }
    let groups: BTreeMap<String, GroupInput> = blocks
        .iter()
        .map(|(name, b)| {
            (
                name.clone(),
                GroupInput {
                    ciphertext: b.ciphertext.clone(),
                    field_hashes: b.field_hashes.clone(),
                },
            )
        })
        .collect();

    let str_of = |key: &str| env.get(key).and_then(Value::as_str).unwrap_or("");
    let expected = compute_row_hash(&RowHashInput {
        device_identity: str_of("device_identity"),
        timestamp: str_of("timestamp"),
        event_id: str_of("event_id"),
        event_type: str_of("event_type"),
        level: str_of("level"),
        prev_hash: str_of("prev_hash"),
        public_fields: &public_out,
        groups: &groups,
    });

    let row_hash_ok = expected == str_of("row_hash");

    // Signature check: verify env["signature"] over env["row_hash"]
    // bytes under env["device_identity"]. Any failure shape (missing
    // key, bad base64, malformed DID) means unverified, never an Err.
    let signature_ok = (|| {
        let did = env.get("device_identity")?.as_str()?;
        let row = env.get("row_hash")?.as_str()?;
        let sig_b64 = env.get("signature")?.as_str()?;
        let sig = signature_from_b64(sig_b64).ok()?;
        DeviceKey::verify_did(did, row.as_bytes(), &sig).ok()
    })()
    .unwrap_or(false);

    SealedValid {
        signature: signature_ok,
        row_hash: row_hash_ok,
    }
}
