//! Session-local encoding of governance fields. The binding digest covers
//! canonical JSON after any referenced rules have been restored.
use super::{
    invalid, Governance, OpenedObject, PolicyRevision, GOVERNANCE_GROUP, POLICY_REVISION_TYPE,
};
use crate::cipher::GroupCipher;
use crate::{
    agents_policy::REQUIRED_FIELDS, canonical::canonical_bytes,
    indexing::index_token_with_template, Result,
};
use hmac::Hmac;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, io::Write, path::PathBuf};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    sync::{Arc, Mutex, RwLock},
};
use subtle::ConstantTimeEq;
use zstd::bulk::{Compressor, Decompressor};

type Fields = Map<String, Value>;
pub(super) type DecodedGroup = (Vec<u8>, Option<Fields>);
type Hashes = BTreeMap<String, String>;
type Index = Hmac<Sha256>;
const LIMIT: usize = 1 << 20;
// The versioned frame reserves a zero dictionary identifier for ordinary Zstd.
const NO_DICTIONARY: [u8; 32] = [0; 32];
const MAGIC: &[u8] = b"\x89TNG\x01";

const HEADER: usize = MAGIC.len() + 1 + NO_DICTIONARY.len();
const COMPRESSED: u8 = 1;
const REFERENCED: u8 = 2;

struct Entry {
    rules: Governance,
    commitments: Hashes,
}

// Reference delivery shares revisions within one codec. Evict by insertion
// order so lookups in the read-heavy path need only a shared lock.
struct RevisionTable {
    entries: HashMap<Arc<str>, Arc<Entry>>,
    order: VecDeque<(Arc<str>, usize)>,
    bytes: usize,
    limits: super::GovernanceCacheConfig,
}

impl RevisionTable {
    fn new(limits: super::GovernanceCacheConfig) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            bytes: 0,
            limits,
        }
    }

    fn insert(&mut self, id: &str, entry: Arc<Entry>, bytes: usize) {
        if self.entries.contains_key(id) || bytes > self.limits.max_bytes {
            return;
        }
        while self.entries.len() >= self.limits.max_entries
            || self.bytes > self.limits.max_bytes - bytes
        {
            let Some((oldest, size)) = self.order.pop_front() else {
                return;
            };
            self.entries.remove(&oldest);
            self.bytes -= size;
        }
        let id: Arc<str> = id.into();
        self.order.push_back((Arc::clone(&id), bytes));
        self.entries.insert(id, entry);
        self.bytes += bytes;
    }
}

pub(crate) struct Codec {
    pub(super) split: Option<super::split::Publisher>,
    use_references: bool,
    encode: Mutex<Compressor<'static>>,
    decode: Mutex<Decompressor<'static>>,
    table: RwLock<RevisionTable>,
    store: Option<PathBuf>,
}

fn output_size(frame: &[u8]) -> Result<usize> {
    match zstd::zstd_safe::get_frame_content_size(frame) {
        Ok(Some(n)) if n <= LIMIT as u64 => {
            usize::try_from(n).map_err(|_| invalid("invalid governance length"))
        }
        Ok(None) => Ok(LIMIT),
        _ => Err(invalid("invalid governance length")),
    }
}

impl Codec {
    pub(crate) fn configured() -> Result<Option<Arc<Self>>> {
        let mode = std::env::var_os("TN_GOVERNANCE_ENCODING").unwrap_or_default();
        let mode = mode
            .to_str()
            .ok_or_else(|| invalid("invalid governance encoding"))?;
        if mode == "native" {
            return Ok(None);
        }
        if !matches!(mode, "" | "zstd" | "zstd-inline") {
            return Err(invalid("unsupported governance encoding"));
        }
        let store = std::env::var_os("TN_GOVERNANCE_STORE").map(PathBuf::from);
        if let Some(dir) = &store {
            if !dir.is_absolute() || !dir.is_dir() {
                return Err(invalid("expected an absolute encrypted rule directory"));
            }
        }
        let catalog = match std::env::var("TN_GOVERNANCE_DELIVERY").as_deref() {
            Ok("catalog") => true,
            Err(std::env::VarError::NotPresent) | Ok("") => false,
            _ => return Err(invalid("unsupported governance delivery")),
        };
        let references = mode != "zstd-inline" && (catalog || store.is_some());
        let split = match std::env::var("TN_GOVERNANCE_LAYOUT").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("" | "inline") => None,
            Ok("split") if !catalog && store.is_none() && mode != "zstd-inline" => {
                Some(super::split::Publisher::new(super::GovernanceCacheConfig::configured()?))
            }
            _ => return Err(invalid("unsupported governance layout or delivery combination")),
        };
        Self::build(references, store, split).map(Some)
    }

    pub(crate) fn create(use_references: bool, store: Option<PathBuf>) -> Result<Arc<Self>> {
        Self::build(use_references, store, None)
    }

    pub(super) fn build(
        use_references: bool,
        store: Option<PathBuf>,
        split: Option<super::split::Publisher>,
    ) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            split,
            use_references,
            store,
            encode: Mutex::new(Compressor::new(3).map_err(|_| invalid("zstd encoder"))?),
            decode: Mutex::new(Decompressor::new().map_err(|_| invalid("zstd decoder"))?),
            table: RwLock::new(RevisionTable::new(super::GovernanceCacheConfig::default())),
        }))
    }

    // Catalog entries come from opened, signed revisions. The optional store
    // also supplies rules checked against the incoming signed field hashes.
    // Neither path supplies an admission decision.
    pub(crate) fn opened(&self, opened: &OpenedObject, index: Option<&Index>) -> Result<()> {
        if !self.use_references
            || opened.object().object_type() != POLICY_REVISION_TYPE
            || !opened.groups().contains_key("policy_revision")
        {
            return Ok(());
        }
        let Some(index) = index else { return Ok(()) };
        let revision = PolicyRevision::from_opened(opened)?;
        self.remember(&revision, index)
    }

    // A reply may use a different enrollment. Its reader must have a delivery
    // path for rules even when it cannot open the input catalog.
    pub(crate) fn publication(&self, revision: &PolicyRevision, index: &Index) -> Result<()> {
        if self.use_references && self.store.is_some() {
            self.remember(revision, index)?;
        }
        Ok(())
    }

    fn remember(&self, revision: &PolicyRevision, index: &Index) -> Result<()> {
        if self
            .table
            .read()
            .map_err(|_| invalid("revision cache lock"))?
            .entries
            .contains_key(revision.id())
        {
            return Ok(());
        }
        let rules = revision.governance().clone();
        let mut commitments = BTreeMap::new();
        for name in REQUIRED_FIELDS {
            commitments.insert(
                name.to_owned(),
                index_token_with_template(index, name, &rules.fields()[name])?,
            );
        }
        self.save_revision(revision.id(), &Arc::new(Entry { rules, commitments }))
    }

    fn save_revision(&self, id: &str, entry: &Arc<Entry>) -> Result<()> {
        // Measure the encoded fields outside the write lock. Hash table and
        // allocation overhead are bounded separately by the entry limit.
        let bytes = id.len()
            + entry.rules.governed_by().len()
            + serde_json::to_vec(entry.rules.fields())?.len()
            + entry
                .commitments
                .iter()
                .map(|(k, v)| k.len() + v.len())
                .sum::<usize>();
        self.table
            .write()
            .map_err(|_| invalid("revision cache lock"))?
            .insert(id, Arc::clone(entry), bytes);
        Ok(())
    }

    fn lookup(&self, fields: &Fields, authority: &str) -> Result<Option<Arc<Entry>>> {
        let Some(id) = fields.get("policy_revision").and_then(Value::as_str) else {
            return Ok(None);
        };
        let entry = self
            .table
            .read()
            .map_err(|_| invalid("revision cache lock"))?
            .entries
            .get(id)
            .cloned();
        if let Some(r) = &entry {
            if r.rules.governed_by() != authority
                || fields.get("policy").and_then(Value::as_str) != Some(r.rules.policy_ref())
            {
                return Err(invalid("governance does not match the exact revision"));
            }
        }
        Ok(entry)
    }

    // Deployments without catalog replication can supply an encrypted shared
    // content directory. It carries no admission decision or reader keys.
    fn address(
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

    fn publish(&self, fields: &Fields, r: &Entry, cipher: &dyn GroupCipher) -> Result<()> {
        let (path, aad) = self.address(r.rules.governed_by(), fields, &r.commitments)?;
        if path.is_file() {
            return Ok(());
        }
        let mut rules = Fields::new();
        for k in REQUIRED_FIELDS {
            rules.insert(k.into(), r.rules.fields()[k].clone());
        }
        let plain = canonical_bytes(&Value::Object(rules))?;
        let compressed = self.compress(&plain)?;
        let bytes = cipher.encrypt_with_aad(&compressed, &aad)?;
        let tmp = path.with_extension(uuid::Uuid::new_v4().to_string());
        let write = (|| -> std::io::Result<()> {
            std::fs::File::create_new(&tmp)?.write_all(&bytes)?;
            std::fs::rename(&tmp, &path)
        })();
        if write.is_err() {
            let _ = std::fs::remove_file(tmp);
            if !path.is_file() {
                return Err(invalid("cannot store encrypted rules"));
            }
        }
        Ok(())
    }

    fn stored_rules(&self, path: PathBuf, aad: &[u8], cipher: &dyn GroupCipher) -> Result<Fields> {
        use std::io::Read;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| f.take((2 * LIMIT + 1) as u64).read_to_end(&mut bytes))
            .map_err(|_| invalid("encrypted rules unavailable"))?;
        if bytes.len() > 2 * LIMIT {
            return Err(invalid("oversized encrypted rules"));
        }
        let z = cipher.decrypt_with_aad(&bytes, aad)?;
        let raw = self.decompress(&z)?;
        let value = super::object::parse_json(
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

    fn fetch(
        &self,
        authority: &str,
        fields: &Fields,
        signed: &Hashes,
        cipher: &dyn GroupCipher,
        index: Option<&Index>,
    ) -> Result<Arc<Entry>> {
        let index = index.ok_or_else(|| invalid("missing governance index"))?;
        let id = super::policy::string_field(fields, "policy_revision")?;
        super::revision::validate_revision_id(id)?;
        let (path, aad) = self.address(authority, fields, signed)?;
        let mut rules = self.stored_rules(path, &aad, cipher)?;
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
            Value::String(super::policy::string_field(fields, "policy")?.to_owned()),
        );
        let entry = Arc::new(Entry {
            rules: Governance::from_body(authority, rules)?,
            commitments,
        });
        Ok(entry)
    }

    pub(super) fn compress(&self, input: &[u8]) -> Result<Vec<u8>> {
        self.encode
            .lock()
            .map_err(|_| invalid("encoder lock"))?
            .compress(input)
            .map_err(|_| invalid("governance compression"))
    }

    pub(super) fn decompress(&self, input: &[u8]) -> Result<Vec<u8>> {
        if zstd::zstd_safe::find_frame_compressed_size(input) != Ok(input.len()) {
            return Err(invalid("expected exactly one zstd frame"));
        }
        let size = output_size(input)?;
        self.decode
            .lock()
            .map_err(|_| invalid("decoder lock"))?
            .decompress(input, size)
            .map_err(|_| invalid("governance decompression"))
    }

    fn residual(
        &self,
        fields: &Fields,
        entry: &Entry,
        tokens: &mut Hashes,
        cipher: &dyn GroupCipher,
    ) -> Result<Vec<u8>> {
        let mut body = Fields::new();
        for (k, v) in fields {
            if let Some(token) = entry.commitments.get(k) {
                if entry.rules.get(k) != Some(v) {
                    return Err(invalid("field differs from signed revision"));
                }
                tokens.insert(k.clone(), token.clone());
            } else {
                body.insert(k.clone(), v.clone());
            }
        }
        if tokens.len() != REQUIRED_FIELDS.len() {
            return Err(invalid("incomplete referenced governance"));
        }
        if self.store.is_some() {
            self.publish(fields, entry, cipher)?;
        }
        canonical_bytes(&Value::Object(body))
    }

    pub(crate) fn encode<'a>(
        &self,
        name: &str,
        authority: &str,
        fields: &Fields,
        plain: &'a [u8],
        tokens: &mut Hashes,
        cipher: &dyn GroupCipher,
    ) -> Result<Cow<'a, [u8]>> {
        // External JWE readers consume the original JSON directly.
        if cipher.kind() != "btn"
            || !matches!(name, "tn.agents" | "policy_revision" | "dataset_edition")
            || plain.len() > LIMIT
        {
            return Ok(Cow::Borrowed(plain));
        }
        let entry = if self.use_references && name == GOVERNANCE_GROUP {
            self.lookup(fields, authority)?
        } else {
            None
        };
        let shortened = entry
            .map(|r| self.residual(fields, &r, tokens, cipher))
            .transpose()?;
        if shortened.is_none() && plain.len() <= HEADER {
            return Ok(Cow::Borrowed(plain));
        }
        let input = shortened.as_deref().unwrap_or(plain);
        let z = self.compress(input)?;
        if shortened.is_none() && z.len() + HEADER >= plain.len() {
            return Ok(Cow::Borrowed(plain));
        }
        let zipped = z.len() < input.len();
        let mut out = Vec::with_capacity(HEADER + input.len().min(z.len()));
        out.extend(MAGIC);
        out.push((u8::from(shortened.is_some()) * REFERENCED) | u8::from(zipped));
        out.extend(NO_DICTIONARY);
        out.extend(if zipped { &z[..] } else { input });
        Ok(Cow::Owned(out))
    }

    pub(crate) fn is_frame(bytes: &[u8]) -> bool {
        bytes.starts_with(MAGIC)
    }

    pub(crate) fn decode(
        &self,
        name: &str,
        authority: &str,
        bytes: &[u8],
        signed: &Hashes,
        cipher: &dyn GroupCipher,
        index: Option<&Index>,
    ) -> Result<DecodedGroup> {
        if !Self::is_frame(bytes) {
            return Err(invalid("invalid governance frame"));
        }
        if cipher.kind() != "btn"
            || !matches!(name, "tn.agents" | "policy_revision" | "dataset_edition")
            || bytes.len() < HEADER
            || bytes.len() > LIMIT + HEADER
            || bytes[MAGIC.len() + 1..HEADER] != NO_DICTIONARY
            || bytes[MAGIC.len()] > (COMPRESSED | REFERENCED)
        {
            return Err(invalid("invalid governance encoding or dictionary"));
        }
        let flags = bytes[MAGIC.len()];
        let referenced = flags & REFERENCED != 0;
        if referenced && (name != GOVERNANCE_GROUP || !self.use_references || index.is_none()) {
            return Err(invalid("revision references unavailable"));
        }
        let inner = &bytes[HEADER..];
        let raw = if flags & COMPRESSED != 0 {
            self.decompress(inner)?
        } else {
            inner.to_owned()
        };
        if !referenced {
            return Ok((raw, None));
        }
        self.restore(authority, &raw, signed, cipher, index)
    }

    fn restore(
        &self,
        authority: &str,
        raw: &[u8],
        signed: &Hashes,
        cipher: &dyn GroupCipher,
        index: Option<&Index>,
    ) -> Result<DecodedGroup> {
        let mut value = super::object::parse_json(
            std::str::from_utf8(raw).map_err(|_| invalid("governance utf8"))?,
        )?;
        if canonical_bytes(&value)? != raw {
            return Err(invalid("noncanonical residual"));
        }
        let fields = value
            .as_object_mut()
            .ok_or_else(|| invalid("governance object required"))?;
        let (r, fetched) = match self.lookup(fields, authority)? {
            Some(r) => (r, false),
            None if self.store.is_some() => {
                (self.fetch(authority, fields, signed, cipher, index)?, true)
            }
            None => return Err(invalid("missing signed policy revision in session")),
        };
        for k in REQUIRED_FIELDS {
            if !signed
                .get(k)
                .is_some_and(|v| bool::from(v.as_bytes().ct_eq(r.commitments[k].as_bytes())))
                || fields
                    .insert(k.to_owned(), r.rules.fields()[k].clone())
                    .is_some()
            {
                return Err(invalid("rule commitment or duplicate rule"));
            }
        }
        let full = canonical_bytes(&value)?;
        if full.len() > LIMIT {
            return Err(invalid("reconstructed governance exceeds limit"));
        }
        let Value::Object(parsed) = value else {
            return Err(invalid("governance object required"));
        };
        if fetched {
            let id = super::policy::string_field(&parsed, "policy_revision")?;
            self.save_revision(id, &r)?;
        }
        Ok((full, Some(parsed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::btn::BtnPublisherCipher;

    fn cipher() -> BtnPublisherCipher {
        let state = tn_btn::PublisherState::setup(tn_btn::Config).unwrap();
        BtnPublisherCipher::from_state(state)
    }

    #[test]
    fn inline_frames_round_trip_and_reject_invalid_headers() {
        let codec = Codec::create(false, None).unwrap();
        let cipher = cipher();
        let fields = Fields::new();
        let plain = vec![b'X'; 1024];
        let frame = codec
            .encode(
                GOVERNANCE_GROUP,
                "issuer",
                &fields,
                &plain,
                &mut Hashes::new(),
                &cipher,
            )
            .unwrap();
        let decode = |body: &[u8]| {
            codec.decode(
                GOVERNANCE_GROUP,
                "issuer",
                body,
                &Hashes::new(),
                &cipher,
                None,
            )
        };
        assert!(frame.len() < plain.len());
        assert_eq!(decode(&frame).unwrap(), (plain.clone(), None));
        for end in 0..HEADER {
            assert!(decode(&frame[..end]).is_err());
        }
        let mut changed = frame.to_vec();
        changed[HEADER - 1] = 1;
        assert!(decode(&changed).is_err());
        changed[HEADER - 1] = 0;
        changed[MAGIC.len()] |= REFERENCED;
        assert!(decode(&changed).is_err());
        changed[MAGIC.len()] = 4;
        assert!(decode(&changed).is_err());
        let mut joined = frame.to_vec();
        joined.extend_from_slice(&frame[HEADER..]);
        assert!(decode(&joined).is_err());
        assert!(decode(&frame[..frame.len() - 1]).is_err());
    }

    #[test]
    fn inline_codec_keeps_short_and_business_payloads_borrowed() {
        let codec = Codec::create(false, None).unwrap();
        let cipher = cipher();
        for (name, length) in [
            (GOVERNANCE_GROUP, HEADER),
            ("data", 4096),
            (GOVERNANCE_GROUP, LIMIT + 1),
        ] {
            let plain = vec![0; length];
            let body = codec
                .encode(
                    name,
                    "issuer",
                    &Fields::new(),
                    &plain,
                    &mut Hashes::new(),
                    &cipher,
                )
                .unwrap();
            assert!(matches!(body, Cow::Borrowed(_)));
        }
        let too_large = codec.compress(&vec![0; LIMIT + 1]).unwrap();
        assert!(codec.decompress(&too_large).is_err());
    }

    #[test]
    fn revision_retention_obeys_entry_and_byte_limits() {
        let device = crate::DeviceKey::generate();
        let text = "## data\n### instruction\nAnalyze.\n### use_for\nResearch.\n### do_not_use_for\nDisclosure.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";
        let rules = Governance::from_markdown(device.did(), text, "test/data", "data").unwrap();
        let entry = Arc::new(Entry {
            rules,
            commitments: Hashes::new(),
        });
        let mut table = RevisionTable::new(super::super::GovernanceCacheConfig {
            max_entries: 2,
            max_bytes: 10,
            ..super::super::GovernanceCacheConfig::default()
        });
        for id in ["a", "b", "b", "c"] {
            table.insert(id, Arc::clone(&entry), 3);
        }
        assert_eq!((table.entries.len(), table.bytes), (2, 6));
        assert!(!table.entries.contains_key("a"));
        table.insert("oversized", Arc::clone(&entry), 11);
        assert_eq!(table.bytes, 6);
        table.insert("d", entry, 9);
        assert_eq!((table.entries.len(), table.bytes), (1, 9));
        assert!(table.entries.contains_key("d"));
    }
}
