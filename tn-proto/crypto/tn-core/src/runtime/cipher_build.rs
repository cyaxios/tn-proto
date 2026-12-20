use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
#[cfg(feature = "hibe")]
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use zeroize::Zeroizing;

use crate::cipher::{
    btn::{BtnPublisherCipher, BtnReaderCipher},
    jwe::JweCipher,
    GroupCipher,
};
use crate::config::{Config, GroupSpec};
use crate::{Error, Result};

use super::GroupState;

type Groups = BTreeMap<String, Arc<RwLock<GroupState>>>;
type BuildCipherResult = Arc<dyn GroupCipher>;

pub(crate) fn build_group_states(
    cfg: &Config,
    master_index_key: &[u8; 32],
    keystore: &Path,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<Groups> {
    let mut groups: BTreeMap<String, Arc<RwLock<GroupState>>> = BTreeMap::new();
    for (name, spec) in &cfg.groups {
        let index_key = crate::indexing::derive_group_index_key(
            master_index_key,
            &cfg.ceremony.id,
            name,
            spec.index_epoch,
        )?;

        let cipher = load_cipher(spec, keystore, name, storage)?;
        let hmac_template = crate::indexing::build_hmac_template(&index_key)?;
        groups.insert(name.clone(), Arc::new(RwLock::new(GroupState { cipher, hmac_template })));
    }
    Ok(groups)
}

fn load_cipher(
    spec: &GroupSpec,
    keystore: &Path,
    group_name: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<BuildCipherResult> {
    match spec.cipher.as_str() {
        "btn" => load_btn(keystore, group_name, storage),
        "jwe" | "bearer" => build_jwe_cipher_with_storage(spec, keystore, group_name, storage),
        #[cfg(feature = "hibe")]
        "hibe" => build_hibe_cipher_with_storage(keystore, group_name, storage),
        #[cfg(not(feature = "hibe"))]
        "hibe" => Err(Error::NotImplemented(
            "HIBE support is not built into this tn-core (the `hibe` feature is off)",
        )),
        other => Err(Error::InvalidConfig(format!("unknown cipher {other:?}"))),
    }
}
pub(crate) fn build_jwe_cipher_with_storage(
    spec: &GroupSpec,
    keystore: &Path,
    group: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<BuildCipherResult> {
    let recipient_public_keys = load_jwe_recipient_public_keys(spec, keystore, group, storage)?;
    let reader_private_keys = load_jwe_reader_private_keys(keystore, group, storage)?;
    let cipher =
        JweCipher::new_with_owned_reader_keys(group, &recipient_public_keys, reader_private_keys)?;
    Ok(Arc::new(cipher))
}

fn load_jwe_recipient_public_keys(
    spec: &GroupSpec,
    keystore: &Path,
    group: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<Vec<[u8; 32]>> {
    let path = keystore.join(format!("{group}.jwe.recipients"));
    if storage.exists(&path) {
        let bytes = storage.read_bytes(&path).map_err(Error::Io)?;
        let entries: Vec<crate::config::GroupRecipient> = serde_json::from_slice(&bytes)?;
        return decode_jwe_public_keys(&entries, group);
    }
    decode_jwe_public_keys(&spec.recipients, group)
}

fn decode_jwe_public_keys(
    recipients: &[crate::config::GroupRecipient],
    group: &str,
) -> Result<Vec<[u8; 32]>> {
    let mut seen = BTreeSet::new();
    let mut keys = Vec::with_capacity(recipients.len());
    for recipient in recipients {
        crate::trust::parse_ed25519_did_key(&recipient.recipient_identity).map_err(|error| {
            Error::InvalidConfig(format!(
                "jwe group {group}: recipient identity is not a valid Ed25519 did:key: {error}"
            ))
        })?;
        if !seen.insert(recipient.recipient_identity.as_str()) {
            return Err(Error::InvalidConfig(format!(
                "jwe group {group}: duplicate recipient {:?}",
                recipient.recipient_identity
            )));
        }
        let encoded = recipient.pub_b64.as_deref().ok_or_else(|| {
            Error::InvalidConfig(format!(
                "jwe group {group}: recipient {:?} has no authenticated pub_b64",
                recipient.recipient_identity
            ))
        })?;
        keys.push(decode_jwe_key(encoded, group, "recipient public key")?);
    }
    Ok(keys)
}

pub(crate) fn load_jwe_reader_private_keys(
    keystore: &Path,
    group: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<Vec<Zeroizing<[u8; 32]>>> {
    let path = keystore.join(format!("{group}.jwe.mykey"));
    let mut keys = Vec::new();
    if storage.exists(&path) {
        let bytes = storage.read_bytes(&path).map_err(Error::Io)?;
        keys.push(raw_jwe_private_key(bytes, group, &path)?);
    }
    let prefix = format!("{group}.jwe.mykey.revoked.");
    let mut archives = storage
        .list(keystore)
        .map_err(Error::Io)?
        .into_iter()
        .filter(|candidate| {
            candidate
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.starts_with(&prefix))
        })
        .collect::<Vec<_>>();
    archives.sort();
    archives.reverse();
    for archive in archives {
        let Ok(bytes) = storage.read_bytes(&archive) else {
            continue;
        };
        if let Ok(key) = raw_jwe_private_key(bytes, group, &archive) {
            keys.push(key);
        }
    }
    Ok(keys)
}

fn raw_jwe_private_key(bytes: Vec<u8>, group: &str, path: &Path) -> Result<Zeroizing<[u8; 32]>> {
    let bytes = Zeroizing::new(bytes);
    if bytes.len() != 32 {
        return Err(Error::InvalidConfig(format!(
            "jwe group {group}: {} must be 32 raw bytes, got {}",
            path.display(),
            bytes.len()
        )));
    }
    let mut key = Zeroizing::new([0_u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

fn decode_jwe_key(encoded: &str, group: &str, label: &str) -> Result<[u8; 32]> {
    let bytes = STANDARD.decode(encoded).map_err(|error| {
        Error::InvalidConfig(format!(
            "jwe group {group}: invalid {label} base64: {error}"
        ))
    })?;
    if STANDARD.encode(&bytes) != encoded {
        return Err(Error::InvalidConfig(format!(
            "jwe group {group}: {label} must use canonical standard base64"
        )));
    }
    bytes.try_into().map_err(|bytes: Vec<u8>| {
        Error::InvalidConfig(format!(
            "jwe group {group}: {label} must decode to 32 bytes, got {}",
            bytes.len()
        ))
    })
}

/// Storage-aware btn cipher builder. Reads `<group>.btn.state` and
/// `<group>.btn.mykit` through `storage`; `*.btn.mykit.retired.<epoch>`
/// and legacy `*.btn.mykit.revoked.<ts>` siblings are discovered through
/// `Storage::list` and read through the same backend.
pub(crate) fn load_btn(
    keystore: &Path,
    group: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<BuildCipherResult> {
    let state_path = keystore.join(format!("{group}.btn.state"));
    let state_exists = storage.exists(&state_path);
    let all_kits = collect_btn_kit_bytes_with_storage(keystore, group, storage)?;
    let has_any_kit = !all_kits.is_empty();

    match (state_exists, has_any_kit) {
        (true, _) => {
            let state_bytes = storage.read_bytes(&state_path).map_err(Error::Io)?;
            let pc = BtnPublisherCipher::from_state_bytes(&state_bytes)?;
            let cipher: Arc<dyn GroupCipher> = if has_any_kit {
                Arc::new(pc.with_reader_kits(&all_kits)?)
            } else {
                Arc::new(pc)
            };
            Ok(cipher)
        }
        (false, true) => {
            let cipher = Arc::new(BtnReaderCipher::from_multi_kit_bytes(&all_kits)?);
            Ok(cipher)
        }
        (false, false) => Err(Error::InvalidConfig(format!(
            "btn group {group}: no {group}.btn.state and no {group}.btn.mykit in keystore"
        ))),
    }
}

/// Storage-aware hibe cipher builder. Reads the group's hibe key files
/// (`<group>.hibe.{mpk,idpath,sk,msk,idpath.history}` plus superseded
/// `<group>.hibe.sk.previous.*`) through `storage` and constructs a native
/// [`HibeCipher`](crate::cipher::hibe::HibeCipher) that seals/opens via the
/// `tn-hibe` scheme. `mpk` and `idpath` are required; the rest are optional
/// (a write-only party holds neither `sk` nor `msk`). Returns the cipher
/// with no btn admin side-table.
///
/// `pub(crate)`: also the hibe candidate loader for the sealed-object
/// key-bag walk (runtime/seal.rs).
#[cfg(feature = "hibe")]
pub(crate) fn build_hibe_cipher_with_storage(
    keystore: &Path,
    group: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<BuildCipherResult> {
    let read_opt = |name: String| -> Result<Option<Vec<u8>>> {
        let p = keystore.join(name);
        if storage.exists(&p) {
            Ok(Some(storage.read_bytes(&p).map_err(Error::Io)?))
        } else {
            Ok(None)
        }
    };

    let mpk = read_opt(format!("{group}.hibe.mpk"))?.ok_or_else(|| {
        Error::InvalidConfig(format!(
            "hibe group {group}: no {group}.hibe.mpk in keystore"
        ))
    })?;
    let idpath_bytes = read_opt(format!("{group}.hibe.idpath"))?.ok_or_else(|| {
        Error::InvalidConfig(format!(
            "hibe group {group}: no {group}.hibe.idpath in keystore"
        ))
    })?;
    let id_path = String::from_utf8(idpath_bytes)
        .map_err(|_| Error::InvalidConfig(format!("hibe group {group}: idpath is not utf-8")))?;

    let sk = read_opt(format!("{group}.hibe.sk"))?;
    let msk = read_opt(format!("{group}.hibe.msk"))?;

    let prior_paths: Vec<String> = match read_opt(format!("{group}.hibe.idpath.history"))? {
        Some(bytes) => {
            let text = String::from_utf8(bytes).map_err(|_| {
                Error::InvalidConfig(format!("hibe group {group}: idpath history is not utf-8"))
            })?;
            let mut out = Vec::new();
            let lines: Vec<&str> = text.split('\n').collect();
            let last = lines.len().saturating_sub(1);
            for (idx, line) in lines.into_iter().enumerate() {
                if line.is_empty() && idx == last {
                    continue;
                }
                if line.ends_with('\r') {
                    return Err(Error::InvalidConfig(format!(
                        "hibe group {group}: idpath history line {} contains CR",
                        idx + 1
                    )));
                }
                let id = crate::cipher::hibe::validate_identity_path(line)?;
                out.push(crate::cipher::hibe::identity_to_path(&id)?);
            }
            out
        }
        None => Vec::new(),
    };

    // Superseded reader keys, newest first (same order the Python loader
    // uses: reverse-sorted `.previous.<ts>` siblings).
    let prev_prefix = format!("{group}.hibe.sk.previous.");
    let mut prev_paths: Vec<PathBuf> = storage
        .list(keystore)
        .map_err(Error::Io)?
        .into_iter()
        .filter(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(&prev_prefix))
        })
        .collect();
    prev_paths.sort();
    prev_paths.reverse();
    let mut prior_sks: Vec<Vec<u8>> = Vec::with_capacity(prev_paths.len());
    for p in prev_paths {
        prior_sks.push(storage.read_bytes(&p).map_err(Error::Io)?);
    }

    let cipher =
        crate::cipher::hibe::HibeCipher::new(&mpk, &id_path, sk, msk, prior_paths, prior_sks)?;
    Ok(Arc::new(cipher))
}

/// Storage-aware kit-bytes collection. Mirrors
/// [`collect_btn_kit_bytes`] but routes the current-kit read through
/// `storage`. Archived-kit discovery uses `Storage::list`; listing errors
/// propagate because treating them as "no archived kits" can hide the only
/// material capable of opening historical rows.
pub(crate) fn collect_btn_kit_bytes_with_storage(
    keystore: &Path,
    group: &str,
    storage: &Arc<dyn crate::storage::Storage>,
) -> Result<Vec<Vec<u8>>> {
    let mut kits: Vec<Vec<u8>> = Vec::new();

    let current = keystore.join(format!("{group}.btn.mykit"));
    if storage.exists(&current) {
        kits.push(storage.read_bytes(&current).map_err(Error::Io)?);
    }

    // Retired + revoked kit discovery: list directory through storage. A
    // backend with no archived kits must return an empty list; an error here
    // is load-bearing because old rows may only decrypt with archived kits.
    let entries = storage.list(keystore).map_err(Error::Io)?;

    let retired_prefix = format!("{group}.btn.mykit.retired.");
    let revoked_prefix = format!("{group}.btn.mykit.revoked.");
    let mut retired: Vec<(std::path::PathBuf, u32)> = Vec::new();
    let mut revoked: Vec<(std::path::PathBuf, u64)> = Vec::new();
    for path in entries {
        let Some(name_str) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(n_str) = name_str.strip_prefix(&retired_prefix) {
            if let Ok(n) = n_str.parse::<u32>() {
                retired.push((path, n));
            }
        } else if let Some(ts_str) = name_str.strip_prefix(&revoked_prefix) {
            let ts: u64 = ts_str.parse().unwrap_or(0);
            revoked.push((path, ts));
        }
    }
    retired.sort_by_key(|b| std::cmp::Reverse(b.1));
    for (path, _) in retired {
        kits.push(storage.read_bytes(&path).map_err(Error::Io)?);
    }
    revoked.sort_by_key(|b| std::cmp::Reverse(b.1));
    for (path, _) in revoked {
        kits.push(storage.read_bytes(&path).map_err(Error::Io)?);
    }

    Ok(kits)
}
