use super::*;
use crate::cipher::{btn::BtnPublisherCipher, GroupCipher};
use crate::governed::{
    compression::Codec, Governance, GovernedDraft, GovernedWriter, UseContext, GOVERNANCE_GROUP,
};
use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

struct Counted {
    inner: BtnPublisherCipher,
    opens: AtomicUsize,
    frames: AtomicUsize,
}

impl Counted {
    fn new() -> Arc<Self> {
        let mut state = tn_btn::PublisherState::setup(tn_btn::Config).unwrap();
        let kit = state.mint().unwrap();
        Arc::new(Self {
            inner: BtnPublisherCipher::from_state(state)
                .with_reader_kit(&kit.to_bytes())
                .unwrap(),
            opens: AtomicUsize::new(0),
            frames: AtomicUsize::new(0),
        })
    }
}

impl GroupCipher for Counted {
    fn supports_sealed_reuse(&self) -> bool {
        true
    }

    fn kind(&self) -> &'static str {
        self.inner.kind()
    }
    fn encrypt(&self, plain: &[u8]) -> Result<Vec<u8>> {
        self.inner.encrypt(plain)
    }
    fn decrypt(&self, block: &[u8]) -> Result<Vec<u8>> {
        self.inner.decrypt(block)
    }
    fn encrypt_with_aad(&self, plain: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.inner.encrypt_with_aad(plain, aad)
    }
    fn decrypt_with_aad(&self, block: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
        self.opens.fetch_add(1, SeqCst);
        let bytes = self.inner.decrypt_with_aad(block, aad)?;
        if Codec::is_frame(&bytes) {
            self.frames.fetch_add(1, SeqCst);
        }
        Ok(bytes)
    }
}

struct Fixture {
    device: crate::DeviceKey,
    governance: Arc<Counted>,
    data: Arc<Counted>,
    codec: Arc<Codec>,
}

impl Fixture {
    fn new() -> Self {
        Self {
            device: crate::DeviceKey::generate(),
            governance: Counted::new(),
            data: Counted::new(),
            codec: Codec::create(false, None).unwrap(),
        }
    }
    fn seal(&self, value: usize) -> GovernedObject {
        self.publish(value, &self.device, |_| {})
    }
    fn publish(
        &self,
        value: usize,
        signer: &crate::DeviceKey,
        edit: impl FnOnce(&mut Governance),
    ) -> GovernedObject {
        let mut writer = GovernedWriter::new(signer)
            .with_group(GOVERNANCE_GROUP, self.governance.clone(), &[7; 32])
            .unwrap()
            .with_group("data", self.data.clone(), &[7; 32])
            .unwrap();
        writer.codec = Some(self.codec.clone());
        let rules = format!("## data\n### instruction\n{}\n### use_for\nResearch.\n### do_not_use_for\nDisclosure.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n", "Analyze. ".repeat(128));
        let mut policy =
            Governance::from_markdown(self.device.did(), &rules, "test/data", "data").unwrap();
        edit(&mut policy);
        let draft = GovernedDraft::new("data", policy)
            .unwrap()
            .group("data", json!({"value":value}))
            .unwrap();
        writer.seal(draft).unwrap()
    }
    fn reader(&self) -> GovernedReader {
        let mut reader = GovernedReader::new()
            .with_group(GOVERNANCE_GROUP, self.governance.clone())
            .unwrap()
            .with_governance_index_key(&[7; 32])
            .unwrap()
            .with_group("data", self.data.clone())
            .unwrap();
        reader.codec = Some(Codec::create(false, None).unwrap());
        reader
    }
}

#[test]
fn reparsed_rows_skip_only_governance_and_repeat_admission() {
    let f = Fixture::new();
    let obj = f.seal(7);
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    for allow in [true, false, true] {
        let parsed = GovernedObject::parse(obj.wire()).unwrap();
        let view = reader.governance(&parsed).unwrap();
        let decision = view.accept(
            UseContext::new("app", "research", "read").unwrap(),
            ["data"],
            |_| Ok(allow),
        );
        assert_eq!(allow, decision.is_ok());
        if let Ok(accepted) = decision {
            assert_eq!(
                reader.open(&accepted, ["data"]).unwrap().groups()["data"]["value"],
                7
            );
        }
    }
    let mut tampered = serde_json::Value::Object(obj.envelope().clone());
    tampered["signature"] = json!("invalid");
    assert!(GovernedObject::parse(&tampered.to_string()).is_err());
    assert_eq!(f.governance.opens.load(SeqCst), 1);
    assert_eq!(f.governance.frames.load(SeqCst), 1);
    assert_eq!(f.data.opens.load(SeqCst), 2);
    assert_eq!(reader.governance_cache_stats().unwrap().hits, 2);
    assert_eq!(reader.policy_cache_stats().unwrap().hits, 0);
    let fresh = f.seal(8);
    assert_ne!(fresh.id(), obj.id());
    assert_eq!(reader.governance(&fresh).unwrap().object().id(), fresh.id());
    assert_eq!(f.governance.opens.load(SeqCst), 2);
    let p = reader.policy_cache_stats().unwrap();
    assert_eq!((p.hits, p.misses, p.entries), (1, 1, 1));
}

#[test]
fn policy_hits_do_not_carry_use_decisions() {
    let f = Fixture::new();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let usage = UseContext::new("app", "research", "read").unwrap();
    let first = f.seal(1);
    let next = f.seal(2);
    reader
        .receive_for(&first, &usage, ["data"], [], |_| Ok(true))
        .unwrap();
    let denied = reader.receive_for(&next, &usage, ["data"], [], |_| Ok(false));
    assert!(denied.is_err());
    assert_eq!(reader.policy_cache_stats().unwrap().hits, 1);
    assert_eq!(f.governance.opens.load(SeqCst), 2);
    assert_eq!(f.data.opens.load(SeqCst), 1);
}

#[test]
fn policy_reuse_checks_writer_revision_and_each_rule() {
    let f = Fixture::new();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    reader.governance(&f.seal(1)).unwrap();
    let other = f.publish(2, &crate::DeviceKey::generate(), |_| {});
    reader.governance(&other).unwrap();
    for key in REQUIRED_FIELDS {
        let changed = f.publish(3, &f.device, |p| {
            p.fields
                .insert(key.to_owned(), json!("Limit access to the report."));
        });
        reader.governance(&changed).unwrap();
    }
    for n in [1, 2, 1] {
        let obj = f.publish(4, &f.device, |p| {
            p.fields
                .insert("policy_revision".into(), json!(format!("sha256:{n:064x}")));
        });
        reader.governance(&obj).unwrap();
    }
    let stats = reader.policy_cache_stats().unwrap();
    assert_eq!((stats.hits, stats.misses, stats.entries), (1, 9, 9));
    assert_eq!(reader.governance_cache_stats().unwrap().hits, 0);
}

#[test]
fn cached_commitments_require_exact_opened_values_and_fresh_bindings() {
    let f = Fixture::new();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let obj = f.seal(5);
    let view = reader.governance(&obj).unwrap();
    let index = &reader.indexes[GOVERNANCE_GROUP];
    let rules = view.governance();
    let block = &obj.groups[GOVERNANCE_GROUP];
    let verify = |body: &serde_json::Map<String, serde_json::Value>| {
        super::super::verify_field_hashes(index, body, block, Some(rules))
    };
    verify(rules.fields()).unwrap();
    for key in REQUIRED_FIELDS.into_iter().chain(["policy"]) {
        let mut fields = rules.fields().clone();
        fields.insert(key.to_owned(), json!("different"));
        assert!(verify(&fields).is_err());
    }
}

#[test]
fn policy_index_tracks_the_most_recent_resident_row() {
    let f = Fixture::new();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig {
            max_entries: 2,
            ..Default::default()
        })
        .unwrap();
    let a = f.seal(1);
    reader.governance(&a).unwrap();
    reader.governance(&f.seal(2)).unwrap();
    reader.governance(&a).unwrap();
    let distinct = |n| {
        f.publish(n, &f.device, |p| {
            p.fields
                .insert("use_for".into(), json!(format!("Report {n}")));
        })
    };
    reader.governance(&distinct(3)).unwrap();
    reader.governance(&f.seal(4)).unwrap();
    let stats = reader.policy_cache_stats().unwrap();
    assert_eq!((stats.hits, stats.entries), (2, 2));
    reader.governance(&distinct(5)).unwrap();
    reader.governance(&distinct(6)).unwrap();
    reader.governance(&f.seal(7)).unwrap();
    let stats = reader.policy_cache_stats().unwrap();
    assert_eq!((stats.hits, stats.misses, stats.entries), (2, 5, 2));
    reader.clear_governance_cache();
    assert_eq!(reader.policy_cache_stats().unwrap().entries, 0);
}

#[test]
fn unindexed_readers_do_not_seed_policy_entries() {
    let f = Fixture::new();
    let reader = GovernedReader::new()
        .with_group(GOVERNANCE_GROUP, f.governance.clone())
        .unwrap()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    for n in 0..2 {
        reader.governance(&f.seal(n)).unwrap();
    }
    let p = reader.policy_cache_stats().unwrap();
    assert_eq!((p.hits, p.misses, p.entries), (0, 0, 0));
}

#[test]
fn cache_is_optional_local_and_cleared_on_key_changes() {
    let f = Fixture::new();
    let obj = f.seal(1);
    let reader = f.reader();
    assert!(reader.governance_cache_stats().is_none());
    assert!(reader.policy_cache_stats().is_none());
    for _ in 0..2 {
        reader.governance(&obj).unwrap();
    }
    assert_eq!(f.governance.opens.load(SeqCst), 2);
    let reader = reader
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    reader.governance(&obj).unwrap();
    let other = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    other.governance(&obj).unwrap();
    assert_eq!(f.governance.opens.load(SeqCst), 4);
    let reader = reader.with_group("another", f.data.clone()).unwrap();
    assert_eq!(reader.governance_cache_stats().unwrap().entries, 0);
    assert_eq!(reader.policy_cache_stats().unwrap().entries, 0);
    reader.governance(&obj).unwrap();
    reader.clear_governance_cache();
    assert_eq!(reader.governance_cache_stats().unwrap().bytes, 0);
    assert_eq!(reader.policy_cache_stats().unwrap().entries, 0);
    reader.governance(&obj).unwrap();
    assert_eq!(f.governance.opens.load(SeqCst), 6);
    let denied = GovernedReader::new()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    for _ in 0..2 {
        assert!(denied.governance(&obj).is_err());
    }
    let stats = denied.governance_cache_stats().unwrap();
    assert_eq!((stats.entries, stats.misses), (0, 2));
}

#[test]
fn entry_and_byte_budgets_bound_retention() {
    let f = Fixture::new();
    let objects = [f.seal(1), f.seal(2), f.seal(3)];
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig {
            max_entries: 2,
            ..GovernanceCacheConfig::default()
        })
        .unwrap();
    for i in [0, 1, 0, 2, 0, 1] {
        reader.governance(&objects[i]).unwrap();
    }
    let stats = reader.governance_cache_stats().unwrap();
    assert_eq!(
        (stats.entries, stats.hits, stats.misses, stats.evictions),
        (2, 2, 4, 2)
    );
    let bytes = stats.bytes / 2;
    let small = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig {
            max_bytes: bytes,
            ..GovernanceCacheConfig::default()
        })
        .unwrap();
    small.governance(&objects[0]).unwrap();
    small.governance(&objects[1]).unwrap();
    assert_eq!(small.governance_cache_stats().unwrap().evictions, 1);
    let tiny = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig {
            max_bytes: 1,
            ..GovernanceCacheConfig::default()
        })
        .unwrap();
    tiny.governance(&objects[0]).unwrap();
    let stats = tiny.governance_cache_stats().unwrap();
    assert_eq!((stats.entries, stats.oversized), (0, 1));
    assert_eq!(tiny.policy_cache_stats().unwrap().entries, 0);
}

#[test]
fn idle_expiry_removes_the_policy_with_its_last_row() {
    let f = Fixture::new();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let object = f.seal(1);
    reader.governance(&object).unwrap();
    let cache = reader.cache.as_ref().unwrap();
    cache
        .lock()
        .entries
        .values_mut()
        .next()
        .unwrap()
        .last_access -= cache.limits.max_idle;
    assert_eq!(reader.policy_cache_stats().unwrap().entries, 0);
    reader.governance(&object).unwrap();
    assert_eq!(reader.governance_cache_stats().unwrap().misses, 2);
    assert_eq!(reader.policy_cache_stats().unwrap().misses, 2);
}

#[test]
fn configured_budget_is_positive_and_fits_in_bytes() {
    use std::ffi::OsStr;
    assert_eq!(cache_bytes(OsStr::new("16")).unwrap(), 16 << 20);
    for bad in ["", "0", "-1", "1.5", "invalid", &usize::MAX.to_string()] {
        assert!(cache_bytes(OsStr::new(bad)).is_err());
    }
}

#[test]
fn simultaneous_receipts_share_one_open() {
    let f = Fixture::new();
    let obj = f.seal(1);
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let parsed = GovernedObject::parse(obj.wire()).unwrap();
                barrier.wait();
                reader.governance(&parsed).unwrap();
            });
        }
    });
    assert_eq!(f.governance.opens.load(SeqCst), 1);
    assert_eq!(reader.governance_cache_stats().unwrap().hits, 7);
}

#[test]
fn receipt_identity_is_the_verified_row_hash() {
    let f = Fixture::new();
    let object = f.seal(1);
    let parsed = GovernedObject::parse(object.wire()).unwrap();
    assert_eq!(parsed.envelope()["row_hash"], parsed.id());
    assert_ne!(parsed.envelope()["event_id"], parsed.id());
}

#[test]
fn clear_during_an_open_does_not_restore_the_entry() {
    let f = Fixture::new();
    let object = f.seal(1);
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let cache = reader.cache.as_ref().unwrap();
    cache
        .open(&object, true, |policy| {
            let value = reader.verify_governance(&object, policy)?;
            reader.clear_governance_cache();
            Ok(value)
        })
        .unwrap();
    assert_eq!(reader.governance_cache_stats().unwrap().entries, 0);
    assert_eq!(reader.policy_cache_stats().unwrap().entries, 0);
    reader.governance(&object).unwrap();
    assert_eq!(f.governance.opens.load(SeqCst), 2);
}

#[test]
fn field_verification_uses_the_selected_enrollment() {
    let f = Fixture::new();
    let object = f.seal(1);
    let reader = GovernedReader::new()
        .with_group(GOVERNANCE_GROUP, f.governance.clone())
        .unwrap()
        .with_governance_index_key(&[8; 32])
        .unwrap()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    assert!(reader.governance(&object).is_err());
    assert_eq!(reader.governance_cache_stats().unwrap().entries, 0);

    let reader = f.reader().with_group_index_key("data", &[8; 32]).unwrap();
    let accepted = reader
        .governance(&object)
        .unwrap()
        .accept(
            UseContext::new("app", "research", "read").unwrap(),
            ["data"],
            |_| Ok(true),
        )
        .unwrap();
    assert!(reader.open(&accepted, ["data"]).is_err());
    assert_eq!(f.data.opens.load(SeqCst), 1);
}

fn split_fixture() -> Fixture {
    use crate::governed::split::Publisher;
    let publisher = Publisher::new(Some(GovernanceCacheConfig::default()));
    Fixture {
        codec: Codec::build(false, None, Some(publisher)).unwrap(),
        ..Fixture::new()
    }
}

#[test]
fn split_rules_are_reused_only_after_authentication() {
    let f = split_fixture();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let usage = UseContext::new("app", "research", "read").unwrap();
    let first = f.seal(1);
    let next = f.seal(2);
    assert_ne!(first.id(), next.id());
    reader
        .receive_for(&first, &usage, ["data"], [], |_| Ok(true))
        .unwrap();
    assert_eq!(f.governance.opens.load(SeqCst), 2);
    reader.governance(&first).unwrap();
    assert_eq!(f.governance.opens.load(SeqCst), 2);
    assert!(reader
        .receive_for(&next, &usage, ["data"], [], |_| Ok(false))
        .is_err());
    assert_eq!(f.governance.opens.load(SeqCst), 3);
    assert_eq!(reader.policy_cache_stats().unwrap().hits, 1);
    assert_eq!(f.data.opens.load(SeqCst), 1);
    let changed = f.publish(3, &f.device, |p| {
        p.fields
            .insert(REQUIRED_FIELDS[0].to_owned(), json!("Review only."));
    });
    reader.governance(&changed).unwrap();
    assert_eq!(f.governance.opens.load(SeqCst), 5);
    assert_eq!(reader.policy_cache_stats().unwrap().hits, 1);
}

#[test]
fn reissued_split_rules_keep_the_current_revision_and_decision() {
    let f = split_fixture();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let publish = |n| {
        f.publish(n, &f.device, |p| {
            p.fields
                .insert("policy_revision".into(), json!(format!("sha256:{n:064x}")));
        })
    };
    let first = reader.governance(&publish(1)).unwrap();
    let next = reader.governance(&publish(2)).unwrap();
    let expected = format!("sha256:{:064x}", 2);
    assert_eq!(next.governance().revision_id(), Some(expected.as_str()));
    assert!(!first.governance().matches_contract(next.governance()));
    assert_ne!(first.digest().unwrap(), next.digest().unwrap());
    let index = &reader.indexes[GOVERNANCE_GROUP];
    let new_block = &next.object().groups[GOVERNANCE_GROUP];
    let verify = |view: &Governance| {
        super::super::verify_field_hashes(index, view.fields(), new_block, Some(first.governance()))
    };
    verify(next.governance()).unwrap();
    assert!(verify(first.governance()).is_err());
    let replay = reader.governance(first.object()).unwrap();
    assert!(replay.governance().matches_contract(first.governance()));
    let decision = next.authorize("inspect", |policy, _| {
        Ok(policy.matches_contract(first.governance()))
    });
    assert!(matches!(decision, Err(crate::Error::UseDenied { .. })));
    assert_eq!(f.data.opens.load(SeqCst), 0);
    assert_eq!(f.governance.opens.load(SeqCst), 3);
    let stats = reader.policy_cache_stats().unwrap();
    assert_eq!((stats.hits, stats.misses), (1, 1));
}

#[test]
fn split_binding_cannot_be_replayed_on_another_object() {
    let f = split_fixture();
    let reader = f
        .reader()
        .with_governance_cache(GovernanceCacheConfig::default())
        .unwrap();
    let first = f.seal(1);
    let second = f.seal(2);
    reader.governance(&first).unwrap();
    let mut binding = first.binding.as_ref().clone();
    binding.id.clone_from(&second.binding.id);
    let aad = binding
        .aad(
            GOVERNANCE_GROUP,
            crate::governed::binding::Input::Governance,
        )
        .unwrap();
    assert!(reader
        .open_group(&first, GOVERNANCE_GROUP, &aad, None)
        .is_err());
}

fn policy_with_length(f: &Fixture, bytes: usize) -> Governance {
    use crate::canonical::canonical_bytes;
    let make = |n: usize| {
        let markdown = format!("## data\n### instruction\nReview \"\u{e9}\".\n{}\n### use_for\nResearch.\n### do_not_use_for\nDisclosure.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n", "X".repeat(n));
        Governance::from_markdown(f.device.did(), &markdown, "test/data", "data").unwrap()
    };
    let size = |p: &Governance| canonical_bytes(&json!(p.fields())).unwrap().len();
    let policy = make(bytes - size(&make(1)) + 1);
    assert_eq!(size(&policy), bytes);
    policy
}

#[test]
fn split_limit_is_identical_for_cold_and_warm_reads() {
    const LIMIT: usize = 1 << 20;
    let f = split_fixture();
    let mut writer = GovernedWriter::new(&f.device)
        .with_group(GOVERNANCE_GROUP, f.governance.clone(), &[7; 32])
        .unwrap()
        .with_group("data", f.data.clone(), &[7; 32])
        .unwrap();
    writer.codec = Some(f.codec.clone());
    for bytes in [LIMIT - 1, LIMIT, LIMIT + 1] {
        let p = policy_with_length(&f, bytes);
        let seal = |n: usize| {
            writer.seal(
                GovernedDraft::new("data", p.clone())
                    .unwrap()
                    .group("data", json!({"n":n}))
                    .unwrap(),
            )
        };
        if bytes > LIMIT {
            let reason = seal(0).unwrap_err();
            assert!(format!("{reason:?}").contains("split governance exceeds limit"));

            continue;
        }
        let reader = f
            .reader()
            .with_governance_cache(GovernanceCacheConfig::default())
            .unwrap();
        let mut counts = vec![];
        for n in 1..=2 {
            let row = seal(n).unwrap();
            let start = f.governance.opens.load(SeqCst);
            let parsed = GovernedObject::parse(row.wire()).unwrap();
            let view = reader.governance(&parsed).unwrap();
            assert_eq!(view.governance().fields(), p.fields());
            let admitted = view.authorize("inspect", |_, _| Ok(true)).unwrap();
            let opened = reader.open(&admitted, ["data"]).unwrap();
            assert_eq!(opened.groups()["data"]["n"], n);
            counts.push(f.governance.opens.load(SeqCst) - start);
            assert_eq!(reader.governance_cache_stats().unwrap().bytes, n * bytes);
        }
        assert_eq!(reader.policy_cache_stats().unwrap().hits, 1);
        assert_eq!(counts, [2, 1]);
    }
}
