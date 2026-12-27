mod governed_support;
mod support;
use governed_support::*;
use serde_json::json;
use tn_runtime::ActionOutcome;

#[test]
fn output_verification_retains_the_configured_lineage_bound() {
    for limit in [4, 4096] {
        let mut fixture = Fixture::new();
        fixture
            .config
            .governed_objects
            .as_mut()
            .unwrap()
            .lineage_max_objects = limit;
        let request = fixture.request("calculation");
        let (_keys, runtime) = fixture.runtime();
        let mut session = runtime.start_session(&request).unwrap();
        let turn = report_turn(&mut session);
        let output = accept(
            &mut session,
            turn,
            "emit_governed_record",
            json!({"report_html":"<p>25%.</p>"}),
        );
        assert_eq!(
            matches!(output, Ok(ActionOutcome::GovernedRelease(_))),
            limit == 4096
        );
    }
}

#[test]
fn independent_output_reader_failure_releases_no_wire() {
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    std::fs::copy(
        fixture.input_kit("tn.agents"),
        fixture
            .config
            .output_reader_key_dir
            .join("tn.agents.btn.mykit"),
    )
    .unwrap();
    let (_keys, runtime) = fixture.runtime();
    let mut session = runtime.start_session(&request).unwrap();
    let turn = report_turn(&mut session);
    assert_eq!(
        accept(
            &mut session,
            turn,
            "emit_governed_record",
            json!({"report_html":"<p>25%.</p>"})
        )
        .unwrap_err()
        .code(),
        "tn_output_readback_failed"
    );
    assert!(runtime.start_session(&request).is_ok());
}

#[test]
fn report_requires_visible_attribution() {
    for (html, code) in [
        (
            "<script>Required credit</script>",
            "tn_report_markup_invalid",
        ),
        ("<p hidden>Required credit</p>", "tn_report_markup_invalid"),
        (
            "<p style=\"opacity:0\">Required credit</p>",
            "tn_report_markup_invalid",
        ),
        (
            "<p>Report without the credit</p>",
            "tn_required_attribution_missing",
        ),
    ] {
        let mut fixture = Fixture::new();
        let request = fixture.request("calculation");
        let section = "finance";
        fixture
            .config
            .report_contract
            .allowed_input_sections
            .insert(section.into());
        fixture.config.report_contract.section_rules.insert(
            section.into(),
            tn_runtime::SectionRule {
                propagate_source_governance: true,
                required_attribution: Some("Required credit".into()),
                required_tool: None,
            },
        );
        let (_keys, runtime) = fixture.runtime();
        let mut session = runtime.start_session(&request).unwrap();
        let turn = report_turn(&mut session);
        assert_eq!(
            accept(
                &mut session,
                turn,
                "emit_governed_record",
                json!({"report_html":html})
            )
            .unwrap_err()
            .code(),
            code
        );
    }
}

fn configure_report_policy(fixture: &mut Fixture) -> tn_core::governed::GovernedObject {
    use tn_core::governed::{ContractBinding, Governance, PolicyRevisionDraft};
    let profile = fixture.config.governed_objects.as_mut().unwrap();
    let source = tn_core::runtime::Objects::open(&profile.native_reader_config_path).unwrap();
    let text="---\nversion: 1\nschema: tn-agents-policy@v1\n---\n## report\n### instruction\nExplain approved results.\n### use_for\nPortfolio research.\n### do_not_use_for\nIndividual disclosure.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";
    let administration =
        Governance::from_markdown(source.did(), text, "report-admin", "report").unwrap();
    let revision = source
        .seal(
            PolicyRevisionDraft::from_markdown(
                source.did(),
                text,
                "report-policy",
                "report",
                "report",
            )
            .unwrap()
            .into_draft(administration)
            .unwrap(),
        )
        .unwrap();
    let mut store: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&profile.metadata_store_path).unwrap()).unwrap();
    store["policy_revisions"]
        .as_array_mut()
        .unwrap()
        .push(json!(revision.wire()));
    std::fs::write(&profile.metadata_store_path, store.to_string()).unwrap();
    profile.contracts.push(tn_runtime::ContractPermission {
        revision_id: revision.id().into(),
        scope: "report".into(),
        allowed_uses: [profile.use_context.clone()].into(),
    });
    profile.report_contract = Some(ContractBinding::new(revision.id(), "report").unwrap());
    revision
}

#[test]
fn configured_report_revision_is_attached_without_replacing_inherited_policies() {
    let mut fixture = Fixture::new();
    let request = fixture.request("calculation");
    let output_path = fixture.config.output_tn_config_path.clone();
    let revision = configure_report_policy(&mut fixture);
    let model_use = fixture
        .config
        .governed_objects
        .as_ref()
        .unwrap()
        .use_context
        .clone();
    let (_keys, runtime) = fixture.runtime();
    let mut session = runtime.start_session(&request).unwrap();
    let turn = report_turn(&mut session);
    let ActionOutcome::GovernedRelease(release) = accept(
        &mut session,
        turn,
        "emit_governed_record",
        json!({"report_html":"<p>25% drawdown.</p>"}),
    )
    .unwrap() else {
        panic!("v2 release")
    };
    let output = tn_core::runtime::Objects::open(&output_path).unwrap();
    let data = output
        .receive_for(
            &release.output_object,
            &model_use,
            ["default"],
            None,
            |_| Ok(true),
        )
        .unwrap();
    assert_eq!(data.policies().unwrap().len(), 3);
    assert!(data
        .policies()
        .unwrap()
        .iter()
        .any(|policy| policy.revision_id() == Some(revision.id())));
    assert_eq!(data.dataset_bindings().unwrap().len(), 2);
}

fn release_report(
    runtime: &tn_runtime::GovernedRuntime,
    request: &[u8],
) -> tn_runtime::GovernedReportRelease {
    let mut session = runtime.start_session(request).unwrap();
    let turn = report_turn(&mut session);
    let outcome = accept(
        &mut session,
        turn,
        "emit_governed_record",
        json!({"report_html":"<p>Maximum drawdown: 25%.</p>"}),
    )
    .unwrap();
    let ActionOutcome::GovernedRelease(release) = outcome else {
        panic!("v2 release required")
    };
    release
}

#[test]
fn native_report_retains_both_contracts_bindings_and_exact_parent() {
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    let source = tn_core::governed::GovernedObject::parse(
        fixture.manifest["publications"]["calculation"]["wire"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let output_path = fixture.config.output_tn_config_path.clone();
    let use_context = fixture
        .config
        .governed_objects
        .as_ref()
        .unwrap()
        .use_context
        .clone();
    let (_keys, runtime) = fixture.runtime();
    let release = release_report(&runtime, &request);
    assert_eq!(release.protocol, "tn.llama.release.v2");
    assert_eq!(release.source_object_id, source.id());
    let object = tn_core::governed::GovernedObject::parse(&release.output_object).unwrap();
    assert_eq!(release.output_object_id, object.id());
    assert_eq!(object.group_names(), vec!["default", "tn.agents"]);
    assert_ne!(object.writer(), source.writer());
    let output = tn_core::runtime::Objects::open(&output_path).unwrap();
    let data = output
        .receive_for(object.wire(), &use_context, ["default"], None, |ctx| {
            assert_eq!(ctx.policies()?.len(), 2);
            assert_eq!(ctx.governance().dataset_bindings()?.len(), 2);
            assert_eq!(ctx.sources()?.len(), 1);
            assert_eq!(ctx.sources()?[0].object_id(), source.id());
            assert_eq!(
                ctx.governance().fields()["release_context"]["destination"],
                "internal-client"
            );
            Ok(true)
        })
        .unwrap();
    assert_eq!(
        data.group("default").unwrap()["report_html"],
        "<p>Maximum drawdown: 25%.</p>"
    );
    assert_eq!(
        data.group("default").unwrap()["request_digest"],
        "sha256:2bc97ee3cc5d7662edb23fa1b6185b2ac5b78663e63696afa17925df7c1c9a8d"
    );
    assert!(data.hidden_groups().is_empty());
    assert!(release
        .trace
        .iter()
        .all(|event| event.event != "source_chain_committed"));
    assert!(runtime.start_session(&request).is_ok());
}

#[test]
fn model_cannot_supply_governance_or_lineage() {
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    let (_keys, runtime) = fixture.runtime();
    let mut session = runtime.start_session(&request).unwrap();
    let turn = report_turn(&mut session);
    assert_eq!(
        accept(
            &mut session,
            turn,
            "emit_governed_record",
            json!({"report_html":"<p>Report.</p>","governance":{}})
        )
        .unwrap_err()
        .code(),
        "tn_report_proposal_invalid"
    );
    assert!(runtime.start_session(&request).is_ok());
}

fn check_delivery(path: std::ffi::OsString) {
    use std::{env, fs};
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    let output_path = fixture.config.output_tn_config_path.clone();
    let use_context = fixture
        .config
        .governed_objects
        .as_ref()
        .unwrap()
        .use_context
        .clone();
    let (_keys, runtime) = fixture.runtime();
    let release = release_report(&runtime, &request);
    let wire = &release.output_object;
    let recipient = || tn_core::runtime::Objects::open(&output_path).unwrap();
    let warm = recipient();
    let read = |peer: &tn_core::runtime::Objects, allow: bool| {
        peer.receive_for(wire, &use_context, ["default"], None, |ctx| {
            assert_eq!(ctx.policies()?.len(), 2);
            assert_eq!(ctx.sources()?[0].object_id(), release.source_object_id);
            Ok(allow)
        })
    };
    let data = read(&warm, true).unwrap();
    assert_eq!(
        data.group("default").unwrap()["report_html"],
        "<p>Maximum drawdown: 25%.</p>"
    );
    if let Some(directory) = env::var_os("TN_GOVERNANCE_STORE") {
        let (block, mut encrypted) = take_rule_block(directory);
        assert!(read(&warm, true).is_ok());
        assert!(read(&warm, false).is_err());
        assert!(read(&recipient(), true).is_err());
        encrypted[0] ^= 1;
        fs::write(&block, encrypted).unwrap();
        assert!(read(&recipient(), true).is_err());
    }
    fs::write(path, wire.len().to_string()).unwrap();
}

fn take_rule_block(directory: std::ffi::OsString) -> (std::path::PathBuf, Vec<u8>) {
    use std::fs;
    let blocks = fs::read_dir(directory)
        .unwrap()
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    assert_eq!(blocks.len(), 1);
    let block = blocks[0].path();
    let encrypted = fs::read(&block).unwrap();
    fs::remove_file(&block).unwrap();
    (block, encrypted)
}

// A child process isolates each delivery profile from concurrent tests.
#[test]
fn governance_delivery_uses_the_output_enrollment() {
    use std::{env, fs, process::Command};

    if let Some(path) = env::var_os("TN_TEST_GOVERNANCE_LENGTH") {
        return check_delivery(path);
    }

    let tmp = tempfile::tempdir().unwrap();
    let size = |mode: &str| {
        let path = tmp.path().join(mode);
        let mut child = Command::new(env::current_exe().unwrap());
        child
            .args([
                "--exact",
                "governance_delivery_uses_the_output_enrollment",
                "--nocapture",
            ])
            .env("TN_TEST_GOVERNANCE_LENGTH", &path)
            .env_remove("TN_GOVERNANCE_ENCODING")
            .env_remove("TN_GOVERNANCE_LAYOUT")
            .env_remove("TN_GOVERNANCE_DELIVERY")
            .env_remove("TN_GOVERNANCE_STORE");
        if mode == "native" {
            child.env("TN_GOVERNANCE_ENCODING", "native");
        } else if mode == "split" {
            child.env("TN_GOVERNANCE_LAYOUT", "split");
            child.env("TN_GOVERNANCE_CACHE", "on");
        } else if mode == "store" {
            let directory = tmp.path().join("rules");
            fs::create_dir(&directory).unwrap();
            child.env("TN_GOVERNANCE_STORE", directory);
        }
        let output = child.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        fs::read_to_string(path).unwrap().parse::<usize>().unwrap()
    };
    let plain = size("native");
    let inline = size("inline");
    let stored = size("store");
    let split = size("split");
    assert!(split > 0);
    eprintln!("Signed response bytes: native={plain}, zstd={inline}, reference={stored}");
    assert!(inline < plain);
    assert!(stored < plain);
}
