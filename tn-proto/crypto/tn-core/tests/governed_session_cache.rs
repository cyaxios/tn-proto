#![cfg(feature = "fs")]

use serde_json::json;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Arc;
use tn_core::governed::UseContext;
use tn_core::governed::{Governance, GovernedDraft};
use tn_core::runtime::{Objects, Session};
use tn_core::Result;

const TEXT: &str = "## sample\n### instruction\nRead the value.\n### use_for\nAnalysis.\n### do_not_use_for\nOther uses.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";

#[test]
fn configured_and_workflow_receipts_reuse_rules_but_repeat_decisions() -> Result<()> {
    std::env::set_var("TN_GOVERNANCE_CACHE", "on");
    std::env::set_var("TN_GOVERNANCE_LAYOUT", "split");
    let app = Session::new(Objects::ephemeral(TEXT, "agents.md", &["default"])?);
    let usage = UseContext::new("app", "research", "read")?;
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    app.configure_receive(usage.clone(), ["default"], move |_| {
        Ok(count.fetch_add(1, SeqCst) != 1)
    })?;
    app.configure_release(usage, "team", "sample", |_| Ok(true))?;
    let workflow = app.workflow("research", "research")?;
    let seal = |doc: &str| {
        let policy = Governance::from_markdown(app.did(), doc, "agents.md", "sample")?;
        app.seal(GovernedDraft::new("sample", policy)?.group("default", json!({"n":7}))?)
    };
    let row = seal(TEXT)?;
    let reader = app.session_reader()?;
    app.receive(&row, "research")?;
    assert!(workflow.receive(&row).is_err());
    workflow.receive(&row)?;
    assert_eq!(reader.governance_cache_stats().unwrap().hits, 2);
    let next = seal(TEXT)?;
    assert_ne!(next.id(), row.id());
    workflow.receive(&next)?;
    assert_eq!(reader.policy_cache_stats().unwrap().hits, 1);
    app.receive(&seal(&TEXT.replace("Review.", "Notify."))?, "research")?;
    assert_eq!(reader.policy_cache_stats().unwrap().misses, 2);
    assert_eq!(calls.load(SeqCst), 5);
    assert_eq!(app.reader()?.governance_cache_stats().unwrap().entries, 0);
    Ok(())
}
