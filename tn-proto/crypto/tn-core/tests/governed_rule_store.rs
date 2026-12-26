#![cfg(feature = "fs")]

use serde_json::json;
use std::{env, fs, path::Path};
use tn_core::governed::{
    Governance, GovernedDraft, GovernedObject, PolicyDag, PolicyRevision, PolicyRevisionDraft,
    POLICY_REVISION_GROUP,
};
use tn_core::providers::*;
use tn_core::runtime::Objects;
use tn_core::Result;

const TEXT: &str = "## sample\n### instruction\nRead the value.\n### use_for\nAnalysis.\n### do_not_use_for\nOther uses.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";

fn revision() -> Result<(PolicyRevision, Governance)> {
    let authority = Objects::ephemeral(TEXT, "agents.md", &[POLICY_REVISION_GROUP])?;
    let draft =
        PolicyRevisionDraft::from_markdown(authority.did(), TEXT, "agents.md", "sample", "values")?;
    let admin = Governance::from_markdown(authority.did(), TEXT, "agents.md", "sample")?;
    let envelope = authority.seal(draft.into_draft(admin)?)?;
    let object = GovernedObject::parse(envelope.wire())?;
    let reader = authority.reader()?;
    let view = reader.governance(&object)?;
    let admission = view.authorize("inspect", |_, _| Ok(object.writer() == authority.did()))?;
    let revision = PolicyRevision::from_opened(&reader.open(&admission, [POLICY_REVISION_GROUP])?)?;
    let mut dag = PolicyDag::new();
    dag.admit(revision.clone(), |r, _| Ok(r.writer() == authority.did()))?;
    let contract = dag.select(revision.id(), "values", |r| {
        Ok(r.writer() == authority.did())
    })?;
    Ok((revision, contract))
}

fn context(who: &ApplicationIdentity, keys: Vec<GroupCapability>) -> Result<Objects> {
    Objects::from_capabilities(who.clone(), KeySet::new(who, keys)?, None)
}

fn publish(
    sender: &Objects,
    policy: &Governance,
    revision: &PolicyRevision,
) -> Result<GovernedObject> {
    sender.prepare_output_policy(revision)?;
    let draft =
        GovernedDraft::new("sample", policy.clone())?.group("default", json!({"value":7}))?;
    let object = sender.seal(draft)?;
    GovernedObject::parse(object.wire())
}

fn receive(
    target: &Objects,
    message: &GovernedObject,
    policy: &Governance,
    writer: &str,
) -> Result<()> {
    let reader = target.reader()?;
    let view = reader.governance(message)?;
    assert!(view.governance().matches_contract(policy));
    let admission = view.authorize("inspect", |_, _| Ok(message.writer() == writer))?;
    let opened = reader.open(&admission, ["default"])?;
    assert_eq!(opened.groups()["default"]["value"], 7);
    Ok(())
}

fn business_grants() -> Result<(GroupCapability, GroupCapability)> {
    let mut state = tn_btn::PublisherState::setup(tn_btn::Config).unwrap();
    let kit = state.mint().unwrap().to_bytes();
    Ok((
        GroupCapability::btn_publisher("default", &state.to_bytes(), &[&kit], [2; 32])?,
        GroupCapability::btn_reader("default", &[kit], [2; 32])?,
    ))
}

struct Enrollment {
    sender: ApplicationIdentity,
    receiver: ApplicationIdentity,
    data: (GroupCapability, GroupCapability),
    policy: Governance,
    revision: PolicyRevision,
}

impl Enrollment {
    fn new() -> Result<Self> {
        let (revision, policy) = revision()?;
        Ok(Self {
            sender: LocalIdentity::generate("source")?.resolve("source")?,
            receiver: LocalIdentity::generate("recipient")?.resolve("recipient")?,
            data: business_grants()?,
            policy,
            revision,
        })
    }

    fn publish(&self, state: &tn_btn::PublisherState) -> Result<GovernedObject> {
        let kits: &[Vec<u8>] = &[];
        let writer = GroupCapability::btn_publisher("tn.agents", &state.to_bytes(), kits, [1; 32])?;
        let sender = context(&self.sender, vec![writer, self.data.0.clone()])?;
        publish(&sender, &self.policy, &self.revision)
    }

    fn open(&self, kit: &[u8], message: &GovernedObject) -> Result<()> {
        let reader = GroupCapability::btn_reader("tn.agents", &[kit], [1; 32])?;
        let recipient = context(&self.receiver, vec![reader, self.data.1.clone()])?;
        receive(&recipient, message, &self.policy, self.sender.did())
    }
}

fn files(path: &Path) -> Result<Vec<std::path::PathBuf>> {
    Ok(fs::read_dir(path)?
        .map(|entry| entry.map(|v| v.path()))
        .collect::<std::io::Result<_>>()?)
}

#[test]
fn stored_rules_follow_generation_and_recipient_changes() -> Result<()> {
    let dir = tempfile::tempdir()?;
    env::remove_var("TN_GOVERNANCE_LAYOUT");
    env::set_var("TN_GOVERNANCE_ENCODING", "zstd");
    env::set_var("TN_GOVERNANCE_STORE", dir.path().canonicalize()?);
    let fixture = Enrollment::new()?;
    let mut state = tn_btn::PublisherState::setup(tn_btn::Config)?;
    let kit = state.mint()?.to_bytes();
    let first = fixture.publish(&state)?;
    fixture.open(&kit, &first)?;
    concurrent_publications(&fixture, &state, &kit)?;
    let file = files(dir.path())?.pop().unwrap();
    fs::write(&file, b"damaged")?;
    assert!(fixture.open(&kit, &first).is_err());
    let repaired = fixture.publish(&state)?;
    fixture.open(&kit, &repaired)?;
    fixture.open(&kit, &first)?;
    assert_eq!(files(dir.path())?.len(), 1);
    delivery_survives_reader_clear(&fixture, &kit, &first, &file)?;
    let other = state.mint()?;
    state.revoke(&other)?;
    fixture.open(&kit, &fixture.publish(&state)?)?;
    assert_eq!(files(dir.path())?.len(), 2);
    let mut next = state.rotate()?.active;
    let current = next.mint()?.to_bytes();
    let changed = fixture.publish(&next)?;
    fixture.open(&current, &changed)?;
    fixture.open(&kit, &first)?;
    assert!(fixture.open(&kit, &changed).is_err());
    assert_eq!(files(dir.path())?.len(), 3);
    Ok(())
}

fn concurrent_publications(
    fixture: &Enrollment,
    state: &tn_btn::PublisherState,
    kit: &[u8],
) -> Result<()> {
    let (left, right) = std::thread::scope(|scope| {
        let worker = scope.spawn(|| fixture.publish(state));
        let right = fixture.publish(state);
        (worker.join().unwrap(), right)
    });
    let first = left?;
    let second = right?;
    assert_ne!(first.id(), second.id());
    fixture.open(kit, &first)?;
    fixture.open(kit, &second)
}

fn delivery_survives_reader_clear(
    fixture: &Enrollment,
    kit: &[u8],
    message: &GovernedObject,
    file: &Path,
) -> Result<()> {
    let grant = GroupCapability::btn_reader("tn.agents", &[kit], [1; 32])?;
    let objects = context(&fixture.receiver, vec![grant, fixture.data.1.clone()])?;
    let reader = objects
        .reader()?
        .with_governance_cache(Default::default())?;
    reader.governance(message)?;
    reader.clear_governance_cache();
    let blob = fs::read(file)?;
    fs::remove_file(file)?;
    let view = objects.reader()?.governance(message)?;
    assert!(view.authorize("inspect", |_, _| Ok(false)).is_err());
    reader.governance(message)?;
    fs::write(file, blob)?;
    Ok(())
}
