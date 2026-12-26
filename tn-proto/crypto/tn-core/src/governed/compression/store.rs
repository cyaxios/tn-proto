//! Optional local delivery of encrypted rules, scoped to the BTN recipient set.
use super::{
    canonical_bytes, index_token_with_template, invalid, Arc, Codec, ConstantTimeEq, Entry, Fields,
    Governance, GroupBlock, GroupCipher, Hashes, Index, Mutex, PathBuf, Result, Sha256, Value,
    LIMIT, NO_DICTIONARY, REQUIRED_FIELDS,
};
use crate::governed::{object, policy, revision};
use sha2::Digest;
use std::io::{Read, Write};
use std::path::Path;

fn context(bytes: &[u8]) -> Result<Vec<u8>> {
    Ok(tn_btn::Ciphertext::from_bytes(bytes)?.recipient_context())
}

fn scoped(path: &Path, aad: &[u8], recipients: &[u8]) -> (PathBuf, [u8; 32]) {
    let mut hash = Sha256::new();
    hash.update(b"tn.governance.rules.v2");
    hash.update(aad);
    hash.update(recipients);
    let id: [u8; 32] = hash.finalize().into();
    (path.with_file_name(hex::encode(id)), id)
}

fn read_blob(path: &Path) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take((2 * LIMIT + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > 2 * LIMIT {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "oversized encrypted rules",
        ));
    }
    Ok(bytes)
}

// Windows can briefly deny a rename while a concurrent publisher closes
// the previous file. Keep the existing entry in place until replacement.
fn replace_blob(mut temporary: tempfile::TempPath, path: &Path) -> std::io::Result<()> {
    let mut delays = [1, 4, 16, 64].into_iter();
    loop {
        match temporary.persist(path) {
            Ok(()) => return Ok(()),
            Err(err) if cfg!(windows) && matches!(err.error.raw_os_error(), Some(5 | 32)) => {
                let Some(ms) = delays.next() else {
                    return Err(err.error);
                };
                temporary = err.path;
                std::thread::sleep(std::time::Duration::from_millis(ms));
            }
            Err(err) => return Err(err.error),
        }
    }
}

impl Codec {
    fn original_address(
        &self,
        authority: &str,
        fields: &Fields,
        signed: &Hashes,
    ) -> Result<(PathBuf, [u8; 32])> {
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| invalid("missing signed policy revision in session"))?;
        let mut h = Sha256::new();
        h.update(b"tn.governance.rules.v1");
        h.update(NO_DICTIONARY);
        h.update(serde_json::to_vec(&(
            authority,
            fields.get("policy"),
            fields.get("policy_revision"),
            REQUIRED_FIELDS.map(|k| signed.get(k)),
        ))?);
        let id: [u8; 32] = h.finalize().into();
        Ok((store.join(hex::encode(id)), id))
    }

    /// Only a referenced publication has prefilled rule commitments at this point.
    pub(crate) fn publish(
        &self,
        authority: &str,
        fields: &Fields,
        tokens: &Hashes,
        cipher: &dyn GroupCipher,
        sealed: &[u8],
    ) -> Result<()> {
        if self.store.is_none() || tokens.is_empty() {
            return Ok(());
        }
        let (base, id) = self.original_address(authority, fields, tokens)?;
        let recipients = context(sealed)?;
        let (path, aad) = scoped(&base, &id, &recipients);
        let entry = self.lookup(fields, authority)?;
        let mut last = entry
            .as_ref()
            .map(|r| r.published.lock())
            .transpose()
            .map_err(|_| invalid("rule publication lock"))?;
        if let Some(expected) = last.as_deref().copied().flatten() {
            if read_blob(&path).is_ok_and(|b| <[u8; 32]>::from(Sha256::digest(b)) == expected) {
                return Ok(());
            }
        }
        let rules = REQUIRED_FIELDS
            .into_iter()
            .map(|k| (k.to_owned(), fields[k].clone()))
            .collect();
        let compressed = self.compress(&canonical_bytes(&Value::Object(rules))?)?;
        let bytes = cipher.encrypt_with_aad(&compressed, &aad)?;
        if bytes.len() > 2 * LIMIT || context(&bytes)? != recipients {
            return Err(invalid("invalid stored rule publication"));
        }
        let parent = path.parent().ok_or_else(|| invalid("invalid rule path"))?;
        let mut temp = tempfile::NamedTempFile::new_in(parent)?;
        temp.write_all(&bytes)?;
        temp.as_file().sync_all()?;
        replace_blob(temp.into_temp_path(), &path)?;
        if let Some(digest) = last.as_deref_mut() {
            *digest = Some(Sha256::digest(bytes).into());
        }
        Ok(())
    }

    fn read_stored(
        &self,
        authority: &str,
        fields: &Fields,
        block: &GroupBlock,
        cipher: &dyn GroupCipher,
    ) -> Result<Fields> {
        let (base, id) = self.original_address(authority, fields, &block.field_hashes)?;
        let recipients = context(&block.ciphertext)?;
        let (path, aad) = scoped(&base, &id, &recipients);
        let (bytes, aad) = match read_blob(&path) {
            Ok(bytes) => (bytes, aad),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (read_blob(&base)?, id),
            Err(e) => return Err(e.into()),
        };
        if context(&bytes)? != recipients {
            return Err(invalid("stored rule recipient mismatch"));
        }
        let raw = self.decompress(&cipher.decrypt_with_aad(&bytes, &aad)?)?;
        let value = object::parse_json(
            std::str::from_utf8(&raw).map_err(|_| invalid("invalid stored rule encoding"))?,
        )?;
        if canonical_bytes(&value)? != raw {
            return Err(invalid("invalid stored rules"));
        }
        match value {
            Value::Object(rules) if rules.len() == REQUIRED_FIELDS.len() => Ok(rules),
            _ => Err(invalid("invalid stored rules")),
        }
    }

    pub(super) fn fetch(
        &self,
        authority: &str,
        fields: &Fields,
        block: &GroupBlock,
        cipher: &dyn GroupCipher,
        index: Option<&Index>,
    ) -> Result<Arc<Entry>> {
        let signed = &block.field_hashes;
        let index = index.ok_or_else(|| invalid("missing governance index"))?;
        let id = policy::string_field(fields, "policy_revision")?;
        revision::validate_revision_id(id)?;
        let mut rules = self.read_stored(authority, fields, block, cipher)?;
        let mut commitments = Hashes::new();
        for k in REQUIRED_FIELDS {
            let v = rules.get(k).ok_or_else(|| invalid("missing stored rule"))?;
            let token = index_token_with_template(index, k, v)?;
            if !signed
                .get(k)
                .is_some_and(|t| bool::from(t.as_bytes().ct_eq(token.as_bytes())))
            {
                return Err(invalid("stored rule commitment mismatch"));
            }
            commitments.insert(k.to_owned(), token);
        }
        rules.insert(
            "policy".into(),
            Value::String(policy::string_field(fields, "policy")?.to_owned()),
        );
        let entry = Arc::new(Entry {
            published: Mutex::default(),
            rules: Governance::from_body(authority, rules)?,
            commitments,
        });
        Ok(entry)
    }
}
