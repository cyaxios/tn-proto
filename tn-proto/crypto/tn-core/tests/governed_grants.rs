#![cfg(feature = "fs")]

use serde_json::json;
use std::sync::Arc;
use tn_core::governed::{Governance, GovernedDraft};
use tn_core::providers::*;
use tn_core::runtime::Objects;
use tn_core::{DeviceKey, Result};

const TEXT: &str = "## sample\n### instruction\nRead the value.\n### use_for\nAnalysis.\n### do_not_use_for\nOther uses.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";

#[test]
fn shared_signer_has_distinct_application_assignments() -> Result<()> {
    let signer = Arc::new(DeviceKey::generate());
    let one = ApplicationIdentity::new("one", signer.clone())?;
    let two = ApplicationIdentity::new("two", signer)?;
    let keys = LocalKeys::generate(&["default"])?;
    keys.assign(&one, &["default"], &[])?;
    let granted = keys.resolve(&one)?;
    assert!(keys.resolve(&two).is_err());
    assert!(Objects::from_capabilities(two, granted, None).is_err());
    Ok(())
}

#[test]
fn reassignment_retires_cloned_grants_and_reader_snapshots() -> Result<()> {
    let actor = LocalIdentity::generate("app")?.resolve("app")?;
    let keys = LocalKeys::generate(&["default"])?;
    let both = ["default", "tn.agents"];
    keys.assign(&actor, &["default"], &both)?;
    let grant = keys.resolve(&actor)?;
    let old = Objects::from_capabilities(actor.clone(), grant.clone(), None)?;
    let policy = Governance::from_markdown(actor.did(), TEXT, "agents.md", "sample")?;
    let draft = GovernedDraft::new("sample", policy)?.group("default", json!({"value":7}))?;
    let reader = old.reader()?.with_governance_cache(Default::default())?;
    let object = old.seal(draft.clone())?;
    let admitted = reader
        .governance(&object)?
        .authorize("inspect", |_, _| Ok(true))?;
    assert!(keys.assign(&actor, &["missing"], &both).is_err());
    reader.open(&admitted, ["default"])?;
    assert!(old.reader()?.open(&admitted, ["default"]).is_err());
    keys.assign(&actor, &[], &both)?;
    assert!(reader.governance(&object).is_err());
    assert!(reader.open(&admitted, ["default"]).is_err());
    assert!(old.seal(draft.clone()).is_err());
    assert!(Objects::from_capabilities(actor.clone(), grant, None).is_err());
    let writer = Objects::from_capabilities(actor.clone(), keys.resolve(&actor)?, None)?;
    let fresh = writer.seal(draft)?;
    let input = writer.reader()?;
    let gate = input
        .governance(&fresh)?
        .authorize("inspect", |_, _| Ok(true))?;
    assert!(input.open(&gate, ["default"]).is_err());
    Ok(())
}

struct SigningHandle {
    key: DeviceKey,
    online: std::sync::atomic::AtomicBool,
}

impl tn_core::PublicationSigner for SigningHandle {
    fn did(&self) -> &str {
        self.key.did()
    }

    fn sign_row(&self, hash: &str) -> Result<[u8; 64]> {
        if !self.online.load(std::sync::atomic::Ordering::Acquire) {
            return Err(tn_core::Error::InvalidConfig("signer offline".into()));
        }
        Ok(self.key.sign(hash.as_bytes()))
    }
}

#[test]
fn publication_uses_the_assigned_handle_and_propagates_signing_failure() -> Result<()> {
    let handle = Arc::new(SigningHandle {
        key: DeviceKey::generate(),
        online: true.into(),
    });
    let actor = ApplicationIdentity::with_signer("app", handle.clone())?;
    let keys = LocalKeys::generate(&["default"])?;
    keys.assign(&actor, &["default"], &["default", "tn.agents"])?;
    let objects = Objects::from_capabilities(actor.clone(), keys.resolve(&actor)?, None)?;
    let policy = Governance::from_markdown(actor.did(), TEXT, "agents.md", "sample")?;
    let draft = GovernedDraft::new("sample", policy)?.group("default", json!({"value":7}))?;
    let object = objects.seal(draft.clone())?;
    assert_eq!(object.writer(), actor.did());
    objects.reader()?.governance(&object)?;
    handle
        .online
        .store(false, std::sync::atomic::Ordering::Release);
    let result = objects.seal(draft);
    assert!(
        matches!(result, Err(tn_core::Error::InvalidConfig(message)) if message == "signer offline")
    );
    Ok(())
}
