//! Per-reader storage for verified governance. Business data, keys and
//! authorization decisions stay outside the cache.
use super::{CachedGovernance, GovernedReader};
use crate::agents_policy::REQUIRED_FIELDS;
use crate::governed::{invalid, Governance, GovernedObject, GOVERNANCE_GROUP};
use crate::Result;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::hash::BuildHasher;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Limits for one reader. The byte budget measures decoded governance bytes.
/// Idle entries are removed on the next cache access.
#[derive(Debug, Clone, Copy)]
pub struct GovernanceCacheConfig {
    /// Maximum number of verified governance entries.
    pub max_entries: usize,
    /// Total decoded governance bytes retained, excluding container overhead.
    pub max_bytes: usize,
    /// An entry expires after this much time without a hit.
    pub max_idle: Duration,
}

impl Default for GovernanceCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 4096,
            max_bytes: 32 << 20,
            max_idle: Duration::from_secs(300),
        }
    }
}

/// Counters are local to the reader and contain no identifiers or policy text.
#[derive(Debug, Default, Clone, Copy)]
pub struct GovernanceCacheStats {
    /// Calls satisfied without opening governance.
    pub hits: u64,
    /// Attempts to open governance, including failed attempts.
    pub misses: u64,
    /// Entries displaced by limits or idle expiry.
    pub evictions: u64,
    /// Successful opens that exceeded the byte budget.
    pub oversized: u64,
    /// Resident entries.
    pub entries: usize,
    /// Resident decoded governance bytes.
    pub bytes: usize,
}

/// Counts successfully verified, bound governance blocks on row cache misses.
/// An exact row hit needs no policy lookup.
#[derive(Debug, Default, Clone, Copy)]
pub struct PolicyCacheStats {
    /// Fresh rows whose five signed rule commitments and values matched.
    pub hits: u64,
    /// Fresh rows that required verification of the five rule commitments.
    pub misses: u64,
    /// Distinct policies indexed in resident rows.
    pub entries: usize,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
struct PolicyKey([u8; 32]);

impl PolicyKey {
    fn for_object(object: &GovernedObject) -> Option<Self> {
        let binding = object.binding.as_ref();
        let block = object.groups.get(GOVERNANCE_GROUP)?;
        let tokens = &block.field_hashes;
        let revision = tokens.get("policy_revision").map_or("", String::as_str);
        #[cfg(feature = "fs")]
        let split = crate::governed::split::Parts::parse(&block.ciphertext).ok()?;
        let mut hash = Sha256::new();
        hash.update(b"tn.reader.policy.v1");
        let mut part = |s: &str| {
            hash.update((s.len() as u64).to_be_bytes());
            hash.update(s.as_bytes());
        };
        part(object.writer());
        part(&binding.governed_by);
        part(&binding.policy);
        part(&binding.object_type);
        // A split revision is in the freshly verified binding. Only the
        // five values from the exact same sealed rule section can be reused.
        #[cfg(feature = "fs")]
        let revision = if split.is_some() { "split" } else { revision };
        part(revision);
        for field in REQUIRED_FIELDS {
            part(tokens.get(field)?);
        }
        #[cfg(feature = "fs")]
        if let Some(parts) = split {
            hash.update(b"sealed rules");
            hash.update((parts.rules.len() as u64).to_be_bytes());
            hash.update(parts.rules);
        }
        Some(Self(hash.finalize().into()))
    }
}

struct Entry {
    value: CachedGovernance,
    policy: Option<PolicyKey>,
    bytes: usize,
    last_access: Instant,
    order: u64,
}

#[derive(Default)]
struct State {
    entries: HashMap<Arc<str>, Entry>,
    // Point to the most recently used row for each policy. The rule strings
    // occupy the row's byte budget once and expire with the last such row.
    policies: HashMap<PolicyKey, Arc<str>>,
    policy_stats: PolicyCacheStats,
    oldest: BTreeMap<u64, Arc<str>>,
    order: u64,
    generation: u64,
    stats: GovernanceCacheStats,
}

impl State {
    fn record_policy(&mut self, policy: Option<PolicyKey>, matched: bool) {
        if policy.is_some() {
            if matched {
                self.policy_stats.hits += 1;
            } else {
                self.policy_stats.misses += 1;
            }
        }
    }

    fn evict(&mut self) {
        if let Some((_, id)) = self.oldest.pop_first() {
            let entry = self.entries.remove(&id).expect("LRU entry");
            if let Some(key) = entry.policy {
                if self.policies.get(&key) == Some(&id) {
                    self.policies.remove(&key);
                }
            }
            self.stats.bytes -= entry.bytes;
            self.stats.evictions += 1;
        }
    }

    fn expire(&mut self, max_idle: Duration) {
        while let Some((_, id)) = self.oldest.first_key_value() {
            if self.entries[id].last_access.elapsed() < max_idle {
                break;
            }
            self.evict();
        }
    }

    fn lookup(&mut self, id: &str, limits: GovernanceCacheConfig) -> Option<CachedGovernance> {
        self.expire(limits.max_idle);
        let entry = self.entries.get_mut(id)?;
        let key = self.oldest.remove(&entry.order).expect("LRU key");
        self.order += 1;
        entry.order = self.order;
        entry.last_access = Instant::now();
        if let Some(policy) = entry.policy {
            self.policies.insert(policy, Arc::clone(&key));
        }
        self.oldest.insert(entry.order, key);
        self.stats.hits += 1;
        Some(entry.value.clone())
    }

    fn insert(
        &mut self,
        id: &str,
        value: CachedGovernance,
        policy: Option<PolicyKey>,
        bytes: usize,
        limits: GovernanceCacheConfig,
    ) {
        if bytes > limits.max_bytes {
            self.stats.oversized += 1;
            return;
        }
        self.expire(limits.max_idle);
        while self.entries.len() >= limits.max_entries
            || self.stats.bytes > limits.max_bytes - bytes
        {
            self.evict();
        }
        let key: Arc<str> = id.into();
        if let Some(policy) = policy {
            self.policies.insert(policy, Arc::clone(&key));
        }
        self.order += 1;
        self.stats.bytes += bytes;
        self.oldest.insert(self.order, Arc::clone(&key));
        self.entries.insert(
            key,
            Entry {
                value,
                policy,
                bytes,
                last_access: Instant::now(),
                order: self.order,
            },
        );
    }
}

pub(super) struct Cache {
    limits: GovernanceCacheConfig,
    state: Mutex<State>,
    // Coalesce concurrent misses without holding the LRU lock during decryption.
    loaders: [Mutex<()>; 32],
}

impl Cache {
    fn new(limits: GovernanceCacheConfig) -> Result<Self> {
        if limits.max_entries == 0 || limits.max_bytes == 0 || limits.max_idle.is_zero() {
            return Err(invalid("governance cache limits must be positive"));
        }
        Ok(Self {
            limits,
            state: Mutex::default(),
            loaders: std::array::from_fn(|_| Mutex::new(())),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn open(
        &self,
        object: &GovernedObject,
        indexed: bool,
        load: impl FnOnce(Option<&Governance>) -> Result<(CachedGovernance, usize)>,
    ) -> Result<CachedGovernance> {
        // GovernedObject::parse verified the row hash and writer signature.
        // The policy reference alone says nothing about this object's bindings.
        let id = object.id();
        let (lane, generation) = {
            let mut state = self.lock();
            if let Some(value) = state.lookup(id, self.limits) {
                return Ok(value);
            }
            (
                usize::from(state.entries.hasher().hash_one(id).to_le_bytes()[0])
                    % self.loaders.len(),
                state.generation,
            )
        };
        let _loading = self.loaders[lane]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let policy = if indexed {
            PolicyKey::for_object(object)
        } else {
            None
        };
        let prior = {
            let mut state = self.lock();
            if let Some(value) = state.lookup(id, self.limits) {
                return Ok(value);
            }
            state.stats.misses += 1;
            policy
                .as_ref()
                .and_then(|k| state.policies.get(k))
                .map(|row| Arc::clone(&state.entries[row].value.0))
        };
        let (value, bytes) = load(prior.as_deref())?;
        let mut state = self.lock();
        if state.generation == generation {
            state.record_policy(policy, prior.is_some());
            state.insert(id, value.clone(), policy, bytes, self.limits);
        }
        Ok(value)
    }

    fn clear(&self) {
        let mut state = self.lock();
        state.generation += 1;
        state.entries.clear();
        state.policies.clear();
        state.oldest.clear();
        state.stats.bytes = 0;
    }
}

impl GovernedReader {
    /// Enable local reuse of verified rows and their indexed rules.
    /// Both share the reader's limits. No cache is created by default.
    pub fn with_governance_cache(mut self, limits: GovernanceCacheConfig) -> Result<Self> {
        self.cache = Some(Box::new(Cache::new(limits)?));
        Ok(self)
    }

    /// Drop verified rows and policies for this reader. Existing views retain
    /// their own references. Catalog and store delivery use a separate, shared
    /// FIFO of revisions with its own byte and entry budgets and no idle timer.
    /// A load in progress cannot repopulate a cleared cache.
    pub fn clear_governance_cache(&self) {
        if let Some(cache) = &self.cache {
            cache.clear();
        }
    }

    /// Inspect this reader's cache without exposing its keys or contents.
    pub fn governance_cache_stats(&self) -> Option<GovernanceCacheStats> {
        self.cache.as_ref().map(|cache| {
            let mut state = cache.lock();
            state.expire(cache.limits.max_idle);
            GovernanceCacheStats {
                entries: state.entries.len(),
                ..state.stats
            }
        })
    }

    /// Inspect policy reuse on fresh rows separately from exact row hits.
    pub fn policy_cache_stats(&self) -> Option<PolicyCacheStats> {
        self.cache.as_ref().map(|cache| {
            let mut state = cache.lock();
            state.expire(cache.limits.max_idle);
            PolicyCacheStats {
                entries: state.policies.len(),
                ..state.policy_stats
            }
        })
    }

    #[cfg(feature = "fs")]
    pub(crate) fn configured_cache(self) -> Result<Self> {
        match GovernanceCacheConfig::configured()? {
            Some(limits) => self.with_governance_cache(limits),
            None => Ok(self),
        }
    }
}

#[cfg(feature = "fs")]
impl GovernanceCacheConfig {
    pub(crate) fn limits() -> Result<Self> {
        let mut limits = Self::default();
        if let Some(mib) = std::env::var_os("TN_GOVERNANCE_CACHE_MIB") {
            limits.max_bytes = cache_bytes(&mib)?;
        }
        Ok(limits)
    }

    pub(crate) fn configured() -> Result<Option<Self>> {
        match std::env::var("TN_GOVERNANCE_CACHE").as_deref() {
            Err(std::env::VarError::NotPresent) | Ok("" | "0" | "off") => Ok(None),
            Ok("1" | "on") => Self::limits().map(Some),
            _ => Err(invalid("TN_GOVERNANCE_CACHE must be on or off")),
        }
    }
}

#[cfg(feature = "fs")]
fn cache_bytes(value: &std::ffi::OsStr) -> Result<usize> {
    value
        .to_str()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&mib| mib > 0)
        .and_then(|mib| mib.checked_mul(1 << 20))
        .ok_or_else(|| invalid("TN_GOVERNANCE_CACHE_MIB must be a positive MiB count"))
}

#[cfg(all(test, feature = "fs"))]
mod tests;
