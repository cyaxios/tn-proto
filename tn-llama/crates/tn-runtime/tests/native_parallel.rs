//! Interleaved, authenticated native model turns with ten independently sealed inputs.
mod governed_support;
mod support;

use governed_support::Fixture;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::sync::{Arc, Barrier};
use tn_core::governed::{GovernedDraft, GovernedObject};
use tn_core::runtime::Objects;
use tn_runtime::{ActionOutcome, GovernedRuntime, ModelTurn, Session};

fn complete_turn(
    session: &mut Session,
    turn: ModelTurn,
    slot: usize,
    ordinal: usize,
    name: &str,
    args: Value,
) -> ActionOutcome {
    let body: Value = serde_json::from_slice(&turn.request_json).unwrap();
    let manifest = support::literal_runnable_manifest(body["max_tokens"].as_u64().unwrap() as u32);
    let prompt = format!("fixture slot {slot} turn {ordinal}");
    turn.permit
        .prepare(&turn.request_json, prompt.as_bytes(), &manifest)
        .unwrap();
    turn.permit
        .begin(
            (slot * 2 + ordinal) as i64,
            slot as i32,
            &turn.request_json,
            prompt.as_bytes(),
            &manifest,
        )
        .unwrap();
    let rest = support::OwnedToolResult {
        id: format!("tool-{slot}-{ordinal}").into_bytes(),
        name: name.as_bytes().to_vec(),
        arguments: serde_json::to_vec(&args).unwrap(),
        raw: b"fixture model tool call".to_vec(),
        content: vec![],
        call_count: 1,
        truncated: false,
        stop_limit: false,
    };
    session
        .accept_model_action(turn.permit, rest.native())
        .unwrap()
}

#[test]
fn ten_native_slots_keep_signed_sources_outputs_and_traces_separate() {
    let mut fixture = Fixture::new();
    fixture.config.max_active_sessions = 10;
    let admission = fixture.config.governed_objects.as_ref().unwrap();
    let model_use = admission.use_context.clone();
    let publisher = Objects::open(&admission.native_reader_config_path).unwrap();
    let sample: Value = serde_json::from_slice(&fixture.request("calculation")).unwrap();
    let original = GovernedObject::parse(sample["tn_object"].as_str().unwrap()).unwrap();
    let gov = publisher.reader().unwrap().governance(&original).unwrap();
    let mut requests = Vec::new();
    for slot in 0..10 {
        let marker = format!("unique-private-input-{slot:02}");
        let draft = GovernedDraft::new("calculation.result", gov.governance().clone())
            .unwrap()
            .group("finance", &json!({"drawdown":marker}))
            .unwrap()
            .group("audit", &json!({"note":"unopened audit section"}))
            .unwrap();
        let source = publisher.seal(draft).unwrap();
        let mut request = sample.clone();
        request["tn_object"] = json!(source.wire());
        request["messages"][0]["content"] =
            json!(format!("Report the drawdown for account {slot}."));
        requests.push((
            source.id().to_owned(),
            serde_json::to_vec(&request).unwrap(),
        ));
    }
    let recipient = Objects::open(&fixture.config.output_tn_config_path).unwrap();
    let traces = fixture.config.raw_trace_dir.clone();
    let audit_file = fixture.config.audit_path.clone();
    let (_private_keys, runtime) = fixture.runtime();
    let sessions: Vec<_> = requests
        .iter()
        .map(|(_, req)| runtime.start_session(req).unwrap())
        .collect();
    assert!(runtime.start_session(&requests[0].1).is_err());
    let barrier = Arc::new(Barrier::new(10));
    let results = std::thread::scope(|scope| {
        let threads: Vec<_> = sessions
            .into_iter()
            .enumerate()
            .map(|(slot, mut session)| {
                let barrier = Arc::clone(&barrier);
                scope.spawn(move || {
                    let select = session.next_model_turn().unwrap();
                    let args = governed_support::decrypt_arguments(&select, &["finance"]);
                    barrier.wait();
                    complete_turn(&mut session, select, slot, 0, "decrypt_value", args);
                    let final_turn = session.next_model_turn().unwrap();
                    let raw = std::str::from_utf8(&final_turn.request_json).unwrap();
                    for field in 0..10 {
                        assert_eq!(
                            raw.contains(&format!("unique-private-input-{field:02}")),
                            field == slot
                        );
                    }
                    let answer = format!("<p>unique-private-input-{slot:02}</p>");
                    let ActionOutcome::GovernedRelease(release) = complete_turn(
                        &mut session,
                        final_turn,
                        slot,
                        1,
                        "emit_governed_record",
                        json!({"report_html":answer}),
                    ) else {
                        panic!("expected signed native output")
                    };
                    (slot, release, answer)
                })
            })
            .collect();
        threads
            .into_iter()
            .map(|job| job.join().unwrap())
            .collect::<Vec<_>>()
    });
    let audit: Vec<Value> = fs::read_to_string(&audit_file)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let mut runs = BTreeSet::new();
    let mut output_ids = BTreeSet::new();
    for (slot, release, answer) in results {
        let expected = &requests[slot].0;
        assert_eq!(&release.source_object_id, expected);
        assert!(runs.insert(release.run_id.clone()));
        assert!(output_ids.insert(release.output_object_id.clone()));
        let output = GovernedObject::parse(&release.output_object).unwrap();
        assert_eq!(output.id(), release.output_object_id);
        let check = recipient
            .receive_for(output.wire(), &model_use, ["default"], None, |ctx| {
                assert_eq!(ctx.sources()?[0].object_id(), expected);
                Ok(true)
            })
            .unwrap();
        assert_eq!(check.group("default").unwrap()["report_html"], answer);
        let trace = fs::read_to_string(traces.join(format!("{}.sensitive.ndjson", release.run_id)))
            .unwrap();
        let events: Vec<Value> = trace
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(events[0]["kind"], "ingress");
        assert_eq!(events.last().unwrap()["kind"], "release");
        assert!(events.iter().all(|event| event["run_id"] == release.run_id));
        let started: Vec<_> = events
            .iter()
            .filter(|event| event["kind"] == "turn_started")
            .collect();
        assert_eq!(started.len(), 2);
        assert!(started.iter().all(|event| event["slot_id"] == slot));
        let bound: Vec<_> = audit
            .iter()
            .filter(|event| event["kind"] == "governance_context_bound")
            .filter_map(|event| {
                let facts: Value =
                    serde_json::from_str(event["facts_json"].as_str().unwrap()).unwrap();
                (facts["source_object_id"] == *expected).then_some((event, facts))
            })
            .collect();
        assert_eq!(bound.len(), 2);
        assert!(bound
            .iter()
            .all(|(event, facts)| facts["session_id"] == release.run_id
                && event["llama_slot_id"] == slot));
    }
    assert_eq!(runs.len(), 10);
    let mut terminal = BTreeMap::new();
    for file in fs::read_dir(&traces).unwrap() {
        let rows = fs::read_to_string(file.unwrap().path()).unwrap();
        let last: Value = serde_json::from_str(rows.lines().last().unwrap()).unwrap();
        *terminal
            .entry(last["kind"].as_str().unwrap().to_string())
            .or_insert(0) += 1;
    }
    assert_eq!(terminal.get("release"), Some(&10));
    assert_eq!(terminal.get("error"), Some(&1));
}

#[test]
fn native_capacity_rejects_over_ten_and_preserves_single_default() {
    let mut fixture = Fixture::new();
    assert_eq!(fixture.config.max_active_sessions, 1);
    fixture.config.max_active_sessions = 11;
    assert!(GovernedRuntime::from_config(fixture.config).is_err());
}
