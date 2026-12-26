//! Self-contained TN governance with independently sealed rules and bindings.
//! The row signature covers both ciphertexts. The binding ciphertext also
//! authenticates the exact rules ciphertext, including its recipient cover.
use super::{compression::Codec, invalid, Governance, GovernanceCacheConfig};
use crate::agents_policy::REQUIRED_FIELDS;
use crate::canonical::canonical_bytes;
use crate::cipher::GroupCipher;
use crate::Result;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, Mutex, Weak};
use std::time::Instant;

type Fields = Map<String, Value>;
type DigestKey = [u8; 32];
const MAGIC: &[u8] = b"\x89TNS\x01";
const LIMIT: usize = 1 << 20;

pub(super) struct Parts<'a> {
    pub rules: &'a [u8],
    pub bindings: &'a [u8],
}

impl<'a> Parts<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Option<Self>> {
        let Some(frame) = bytes.strip_prefix(MAGIC) else {
            return Ok(None);
        };
        let bad = || invalid("invalid split governance frame");
        let (len, body) = frame.split_at_checked(4).ok_or_else(bad)?;
        let n = u32::from_be_bytes(len.try_into().map_err(|_| bad())?) as usize;
        if n == 0 || n >= body.len() || body.len() > 4 * LIMIT {
            return Err(bad());
        }
        let (rules, bindings) = body.split_at(n);
        Ok(Some(Self { rules, bindings }))
    }

    pub fn open(
        &self,
        codec: &Codec,
        aad: &[u8],
        rule_context: &[u8],
        prior: Option<&Governance>,
        decrypt: impl Fn(&[u8], &[u8]) -> Result<Vec<u8>>,
    ) -> Result<(Fields, Vec<u8>)> {
        let binding_json =
            codec.decompress(&decrypt(self.bindings, &binding_aad(aad, self.rules))?)?;
        let mut fields = parse_fields(&binding_json)?;
        let rules;
        let verified = if let Some(prior) = prior {
            prior.fields()
        } else {
            let json = codec.decompress(&decrypt(self.rules, &rule_aad(rule_context))?)?;
            rules = parse_fields(&json)?;
            if rules.len() != REQUIRED_FIELDS.len() {
                return Err(invalid("unexpected fields in sealed policy"));
            }
            &rules
        };
        for name in REQUIRED_FIELDS {
            let rule = verified
                .get(name)
                .ok_or_else(|| invalid("missing policy field"))?;
            if fields.insert(name.to_owned(), rule.clone()).is_some() {
                return Err(invalid("policy field repeated in bindings"));
            }
        }
        let value = Value::Object(fields);
        let bytes = canonical_bytes(&value)?;
        if bytes.len() > LIMIT {
            return Err(invalid("split governance exceeds limit"));
        }
        let Value::Object(fields) = value else {
            return Err(invalid("split governance requires an object"));
        };
        Ok((fields, bytes))
    }
}

fn parse_fields(bytes: &[u8]) -> Result<Fields> {
    let source = std::str::from_utf8(bytes).map_err(|_| invalid("invalid split JSON"))?;
    let value = super::object::parse_json(source)?;
    if canonical_bytes(&value)? != bytes {
        return Err(invalid("non-canonical split governance"));
    }
    match value {
        Value::Object(fields) => Ok(fields),
        _ => Err(invalid("split governance requires an object")),
    }
}

fn rule_aad(aad: &[u8]) -> Vec<u8> {
    [MAGIC, b"R", aad].concat()
}

fn binding_aad(aad: &[u8], rules: &[u8]) -> Vec<u8> {
    [MAGIC, b"B", &Sha256::digest(rules)[..], aad].concat()
}

fn add(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

struct Sealed {
    cipher: Weak<dyn GroupCipher>,
    touched: Instant,
    bytes: Arc<[u8]>,
}

#[derive(Default)]
struct Published {
    entries: HashMap<DigestKey, Sealed>,
    order: BTreeSet<(Instant, DigestKey)>,
    bytes: usize,
}

impl Published {
    fn discard(&mut self) {
        if let Some((_, id)) = self.order.pop_first() {
            if let Some(entry) = self.entries.remove(&id) {
                self.bytes -= entry.bytes.len();
            }
        }
    }

    fn find(
        &mut self,
        id: &DigestKey,
        cipher: &Arc<dyn GroupCipher>,
        limits: GovernanceCacheConfig,
    ) -> Option<Arc<[u8]>> {
        while self
            .order
            .first()
            .is_some_and(|(when, _)| when.elapsed() >= limits.max_idle)
        {
            self.discard();
        }
        let item = self.entries.get_mut(id)?;
        if !item.cipher.ptr_eq(&Arc::downgrade(cipher)) {
            // Keep sealed rules within one immutable publisher snapshot.
            *self = Self::default();
            return None;
        }
        self.order.remove(&(item.touched, *id));
        item.touched = Instant::now();
        self.order.insert((item.touched, *id));
        Some(item.bytes.clone())
    }

    fn remember(&mut self, id: DigestKey, item: Sealed, limits: GovernanceCacheConfig) {
        let size = item.bytes.len();
        if limits.max_entries == 0 || size > limits.max_bytes || self.entries.contains_key(&id) {
            return;
        }
        while self.entries.len() >= limits.max_entries || self.bytes > limits.max_bytes - size {
            self.discard();
        }
        self.order.insert((item.touched, id));
        self.bytes += size;
        self.entries.insert(id, item);
    }
}

/// A publisher retains only encrypted bytes for its immutable cipher snapshot.
pub(super) struct Publisher {
    limits: Option<GovernanceCacheConfig>,
    rules: Mutex<Published>,
}

impl Publisher {
    pub fn new(limits: Option<GovernanceCacheConfig>) -> Self {
        Self {
            limits,
            rules: Mutex::default(),
        }
    }

    fn seal_rules(
        &self,
        codec: &Codec,
        cipher: &Arc<dyn GroupCipher>,
        aad: &[u8],
        plain: &[u8],
    ) -> Result<Arc<[u8]>> {
        let Some(limits) = self.limits.filter(|_| cipher.supports_sealed_reuse()) else {
            return Ok(cipher
                .encrypt_with_aad(&codec.compress(plain)?, aad)?
                .into());
        };
        let mut key = Sha256::new();
        add(&mut key, aad);
        add(&mut key, plain);
        let id = key.finalize().into();
        let lock = || {
            self.rules
                .lock()
                .map_err(|_| invalid("sealed section cache lock"))
        };
        if let Some(hit) = lock()?.find(&id, cipher, limits) {
            return Ok(hit);
        }
        let sealed: Arc<[u8]> = cipher
            .encrypt_with_aad(&codec.compress(plain)?, aad)?
            .into();
        let item = Sealed {
            cipher: Arc::downgrade(cipher),
            touched: Instant::now(),
            bytes: sealed.clone(),
        };
        lock()?.remember(id, item, limits);
        Ok(sealed)
    }

    pub fn seal(
        &self,
        codec: &Codec,
        cipher: &Arc<dyn GroupCipher>,
        aad: &[u8],
        rule_context: &[u8],
        fields: &Fields,
    ) -> Result<Vec<u8>> {
        let mut rules = Fields::new();
        let mut bindings = Fields::new();
        for (name, value) in fields {
            let target = if REQUIRED_FIELDS.contains(&name.as_str()) {
                &mut rules
            } else {
                &mut bindings
            };
            target.insert(name.clone(), value.clone());
        }
        let rules = canonical_bytes(&Value::Object(rules))?;
        let bindings = canonical_bytes(&Value::Object(bindings))?;
        if rules.len() + bindings.len() - 1 > LIMIT {
            return Err(invalid("split governance exceeds limit"));
        }
        let rules = self.seal_rules(codec, cipher, &rule_aad(rule_context), &rules)?;
        let bindings =
            cipher.encrypt_with_aad(&codec.compress(&bindings)?, &binding_aad(aad, &rules))?;
        if rules.len() + bindings.len() > 4 * LIMIT {
            return Err(invalid("split ciphertext exceeds limit"));
        }
        let len = (rules.len() as u32).to_be_bytes();
        Ok([MAGIC, &len, &rules, &bindings].concat())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cipher::btn::BtnPublisherCipher;
    use std::time::Duration;

    #[test]
    fn invalid_split_lengths_are_rejected() {
        for n in [0_u32, 2, u32::MAX] {
            let wire = [MAGIC, &n.to_be_bytes(), &[1, 2]].concat();
            assert!(Parts::parse(&wire).is_err());
        }
        assert!(Parts::parse(MAGIC).is_err());
        let wire = [MAGIC, &1u32.to_be_bytes(), &vec![0; 4 * LIMIT + 1]].concat();
        assert!(Parts::parse(&wire).is_err());
    }

    #[test]
    fn publisher_retains_only_rules_and_refreshes_idle_time() -> Result<()> {
        let cipher: Arc<dyn GroupCipher> = Arc::new(BtnPublisherCipher::from_state(
            tn_btn::PublisherState::setup(tn_btn::Config)?,
        ));
        let codec = Codec::create(false, None)?;
        let limits = GovernanceCacheConfig::default();
        let publisher = Publisher::new(Some(limits));
        let fields = Fields::new();
        let seal = |i: u8| publisher.seal(&codec, &cipher, &[i], b"policy", &fields);
        let first = seal(0)?;
        let original = Parts::parse(&first)?.unwrap();
        {
            let mut cache = publisher.rules.lock().unwrap();
            let (_, id) = cache.order.pop_first().unwrap();
            let past = Instant::now().checked_sub(Duration::from_secs(1)).unwrap();
            cache.entries.get_mut(&id).unwrap().touched = past;
            cache.order.insert((past, id));
        }
        let before = Instant::now();
        for i in 1..64 {
            let wire = seal(i)?;
            let next = Parts::parse(&wire)?.unwrap();
            assert_eq!(next.rules, original.rules);
            assert_ne!(next.bindings, original.bindings);
        }
        let cache = publisher.rules.lock().unwrap();
        assert_eq!(cache.entries.len(), 1);
        assert_eq!(cache.order.len(), 1);
        assert!(cache.order.first().unwrap().0 >= before);
        assert_eq!(cache.bytes, original.rules.len());
        assert_eq!(publisher.limits.unwrap().max_bytes, limits.max_bytes);
        Ok(())
    }
}
