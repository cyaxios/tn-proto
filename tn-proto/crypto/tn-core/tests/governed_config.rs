#![cfg(feature = "fs")]

use serde_json::json;
use std::fs;
use std::path::Path;
use tn_core::governed::{Governance, GovernedDraft};
use tn_core::runtime::Objects;
use tn_core::{DeviceKey, Error, Result};

const TEXT: &str = "## sample\n### instruction\nRead the value.\n### use_for\nAnalysis.\n### do_not_use_for\nOther uses.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";

fn prepare(root: &Path, key: &DeviceKey) -> Result<()> {
    let dir = root.join("keys");
    fs::create_dir_all(&dir)?;
    fs::write(dir.join("local.private"), key.private_bytes())?;
    fs::write(dir.join("index_master.key"), [5; 32])?;
    for group in ["tn.agents", "default"] {
        let mut state = tn_btn::PublisherState::setup(tn_btn::Config)?;
        let kit = state.mint()?.to_bytes();
        fs::write(dir.join(format!("{group}.btn.mykit")), kit)?;
        fs::write(dir.join(format!("{group}.btn.state")), state.to_bytes())?;
    }
    fs::create_dir_all(root.join(".tn/config"))?;
    fs::write(root.join(".tn/config/agents.md"), TEXT)?;
    Ok(())
}

fn settings(path: &Path, did: &str, allowed: &[&str]) -> Result<()> {
    let group = json!({"policy":"private", "cipher":"btn", "index_epoch":0});
    let config = json!({
        "ceremony":{"id":"local"},
        "device":{"device_identity":did},
        "keystore":{"path":"keys"},
        "groups":{"tn.agents":group,"default":group},
        "trust":{"writers":allowed},
    });
    fs::write(path, config.to_string())?;
    Ok(())
}

#[test]
fn file_readers_check_identity_and_writer_on_every_receipt() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("tn.yaml");
    let key = DeviceKey::generate();
    let other = DeviceKey::generate();
    prepare(dir.path(), &key)?;
    settings(&path, other.did(), &[])?;
    assert!(Objects::open(&path).is_err());
    settings(&path, key.did(), &[key.did(), key.did()])?;
    assert!(Objects::open(&path).is_err());
    settings(&path, key.did(), &[key.did()])?;
    let publisher = Objects::open(&path)?;
    let policy = Governance::from_markdown(key.did(), TEXT, "agents.md", "sample")?;
    let draft = GovernedDraft::new("sample", policy)?.group("default", json!({"value":7}))?;
    let object = publisher.seal(draft)?;
    publisher.reader()?.governance(&object)?;
    settings(&path, key.did(), &[other.did()])?;
    let child = dir.path().join("child.yaml");
    fs::write(&child, "extends: tn.yaml\ntrust:\n  writers: []\n")?;
    assert!(matches!(
        Objects::open(&child)?.reader()?.governance(&object),
        Err(Error::AccessDenied(_))
    ));
    let reader = Objects::open(&path)?
        .reader()?
        .with_governance_cache(Default::default())?;
    for _ in 0..2 {
        assert!(matches!(
            reader.governance(&object),
            Err(Error::AccessDenied(_))
        ));
    }
    Ok(())
}

#[test]
fn retained_kits_are_explicit_and_revoked_kits_are_ignored() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let key = DeviceKey::generate();
    prepare(dir.path(), &key)?;
    let path = dir.path().join("tn.yaml");
    settings(&path, key.did(), &[])?;
    let keys = dir.path().join("keys");
    let policy = Governance::from_markdown(key.did(), TEXT, "agents.md", "sample")?;
    let draft = GovernedDraft::new("sample", policy)?.group("default", json!({"value":7}))?;
    let object = Objects::open(&path)?.seal(draft)?;
    let kit = keys.join("tn.agents.btn.mykit");
    let revoked = kit.with_extension("mykit.revoked.7");
    fs::rename(&kit, &revoked)?;
    let reader = Objects::open(&path)?.reader()?;
    assert!(reader.governance(&object).is_err());
    fs::rename(revoked, kit.with_extension("mykit.retired.7"))?;
    Objects::open(&path)?.reader()?.governance(&object)?;
    Ok(())
}
