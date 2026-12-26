mod governed_support;
mod support;
use governed_support::*;
use serde_json::{json, Value};
use tn_runtime::{GovernedRuntime, State};

#[test]
fn admission_enforces_configured_lineage_bound() {
    for limit in [1, 4096] {
        let mut fixture = Fixture::new();
        fixture
            .config
            .governed_objects
            .as_mut()
            .unwrap()
            .lineage_max_objects = limit;
        let request = fixture.request("calculation");
        let (_keys, runtime) = fixture.runtime();
        let result = runtime.start_session(&request);
        assert_eq!(result.is_ok(), limit == 4096);
    }
}

#[test]
fn missing_configured_section_terminalizes_and_releases_capacity() {
    let mut fixture = Fixture::new();
    let request = fixture.request("calculation");
    fixture
        .config
        .allowed_input_groups
        .insert("not_present".into());
    fixture.config.report_contract.allowed_input_sections = ["not_present".into()].into();
    let (_keys, runtime) = fixture.runtime();
    assert_eq!(
        runtime.start_session(&request).unwrap_err().code(),
        "tn_section_selection_invalid"
    );
    assert_eq!(
        runtime.start_session(&request).unwrap_err().code(),
        "tn_section_selection_invalid"
    );
}

#[test]
fn absent_business_capability_cannot_reach_value_bearing_turn() {
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    let path = &fixture
        .config
        .governed_objects
        .as_ref()
        .unwrap()
        .native_reader_config_path;
    let mut config: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    config["groups"].as_object_mut().unwrap().remove("finance");
    std::fs::write(path, config.to_string()).unwrap();
    let (_keys, runtime) = fixture.runtime();
    let mut session = runtime.start_session(&request).unwrap();
    assert_eq!(
        select(&mut session, &["finance"]).unwrap_err().code(),
        "tn_governed_group_open_failed"
    );
    assert_eq!(session.state(), State::Failed);
    assert!(session.next_model_turn().is_err());
}

#[test]
fn metadata_extra_contract_requires_its_own_accepted_authority() {
    use tn_core::governed::{Governance, UseContext};
    let mut fixture = Fixture::new();
    let profile = fixture.config.governed_objects.as_mut().unwrap();
    let objects = tn_core::runtime::Objects::open(&profile.native_reader_config_path).unwrap();
    let foreign = tn_core::DeviceKey::generate();
    let text="---\nversion: 1\nschema: tn-agents-policy@v1\n---\n## report\n### instruction\nReport.\n### use_for\nResearch.\n### do_not_use_for\nDisclosure.\n### consequences\nReview.\n### on_violation_or_error\nRefuse.\n";
    let policy =
        Governance::from_markdown(foreign.did(), text, "foreign-policy", "report").unwrap();
    let mut data = objects
        .receive_for(
            fixture.manifest["publications"]["policy_earlier"]["wire"]
                .as_str()
                .unwrap(),
            &UseContext::new("fixture", "administration", "inspect").unwrap(),
            ["policy_revision"],
            None,
            |_| Ok(true),
        )
        .unwrap();
    objects.attach(&mut data, policy, |_| Ok(true)).unwrap();
    let changed = objects
        .release(
            &mut data,
            "tn.policy.revision",
            "administration",
            "catalog",
            |_| Ok(true),
        )
        .unwrap();
    profile.contracts.truncate(1);
    profile.contracts[0].revision_id = changed.id().to_owned();
    std::fs::write(
        &profile.metadata_store_path,
        json!({"policy_revisions":[changed.wire()],"dataset_editions":[],"publications":[]})
            .to_string(),
    )
    .unwrap();
    let result = GovernedRuntime::from_config(fixture.config);
    assert_eq!(
        result
            .err()
            .expect("foreign governing authority denied")
            .code(),
        "tn_governed_authority_denied"
    );
}

#[test]
fn all_contracts_are_accepted_before_decryption_or_business_exposure() {
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    let (_keys, runtime) = fixture.runtime();
    let mut session = runtime.start_session(&request).unwrap();
    let turn = session.next_model_turn().unwrap();
    assert_eq!(
        control(&turn)["applicable_source_governance"]["sources"][0]["governance"]
            ["dataset_bindings"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(runtime.start_session(&request).is_err());
    session.abort().unwrap();
    assert!(runtime.start_session(&request).is_ok());
}

#[test]
fn either_contract_can_refuse_and_capacity_is_released() {
    for denied in 0..2 {
        let mut fixture = Fixture::new();
        let request = fixture.request("calculation");
        fixture.config.governed_objects.as_mut().unwrap().contracts[denied].allowed_uses =
            [tn_core::governed::UseContext::new(
                "another-app",
                "portfolio_analysis",
                "generate_report",
            )
            .unwrap()]
            .into();
        let (_keys, runtime) = fixture.runtime();
        assert_eq!(
            runtime.start_session(&request).unwrap_err().code(),
            "tn_governed_use_denied"
        );
        assert_eq!(
            runtime.start_session(&request).unwrap_err().code(),
            "tn_governed_use_denied"
        );
    }
}

#[test]
fn lost_contract_binding_or_ancestor_refuses_before_selection() {
    for publication in ["lost_contract", "lost_binding", "unreached_origins"] {
        let mut fixture = Fixture::new();
        let request = fixture.request(publication);
        fixture.config.expected_event_type = fixture.manifest["publications"][publication]
            ["object_type"]
            .as_str()
            .unwrap()
            .into();
        let (_keys, runtime) = fixture.runtime();
        assert_eq!(
            runtime.start_session(&request).unwrap_err().code(),
            "tn_governed_use_denied"
        );
    }
}

#[test]
fn unapproved_group_cannot_open_business_data() {
    let fixture = Fixture::new();
    let request = fixture.request("calculation");
    let (_keys, runtime) = fixture.runtime();
    let mut session = runtime.start_session(&request).unwrap();
    assert!(select(&mut session, &["audit"]).is_err());
    assert_eq!(session.state(), State::Failed);
}

#[test]
fn metadata_substitution_and_wrong_authority_fail_startup() {
    for wrong_authority in [true, false] {
        let mut fixture = Fixture::new();
        if wrong_authority {
            fixture
                .config
                .governed_objects
                .as_mut()
                .unwrap()
                .authority_writers = ["did:key:wrong".into()].into();
        } else {
            let path = &fixture
                .config
                .governed_objects
                .as_ref()
                .unwrap()
                .metadata_store_path;
            let mut store: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            store["dataset_editions"][1] =
                fixture.manifest["publications"]["edition_earlier"]["wire"].clone();
            std::fs::write(path, store.to_string()).unwrap();
        }
        assert!(GovernedRuntime::from_config(fixture.config).is_err());
    }
}

#[test]
fn live_catalog_admits_signed_records_without_revision_permissions() {
    use std::fs;
    let mut fixture = Fixture::new();
    let request = fixture.request("calculation");
    let p = &fixture.manifest["publications"];
    let empty = json!({"policy_revisions":[], "dataset_editions":[], "publications":[]});
    let first = json!({"policy_revisions":[p["policy_earlier"]["wire"]],
        "dataset_editions":[p["edition_earlier"]["wire"]],
        "publications":[p["source_earlier"]["wire"]]});
    let second = json!({"policy_revisions":[p["policy_later"]["wire"]],
        "dataset_editions":[p["edition_later"]["wire"]],
        "publications":[p["source_later"]["wire"],p["joined"]["wire"]]});
    let dir = tempfile::tempdir().unwrap();
    let profile = fixture.config.governed_objects.as_mut().unwrap();
    profile.contracts.clear();
    profile.catalog_updates_dir = Some(dir.path().to_owned());
    fs::write(&profile.metadata_store_path, empty.to_string()).unwrap();
    let (_keys, runtime) = fixture.runtime();
    assert!(runtime.start_session(&request).is_err());
    let publish = |n: usize, batch: &serde_json::Value| {
        fs::write(dir.path().join(format!("{n}.json")), batch.to_string()).unwrap();
    };
    publish(1, &first);
    assert!(runtime.start_session(&request).is_err());
    // A warm request must not reload this batch.
    fs::remove_file(dir.path().join("1.json")).unwrap();
    let mut damaged = second.clone();
    damaged["dataset_editions"][0] = json!("invalid signed edition");
    publish(2, &damaged);
    assert!(runtime.start_session(&request).is_err());
    for key in ["contracts", "retire"] {
        let mut unsigned = second.clone();
        unsigned[key] = json!([]);
        publish(2, &unsigned);
        assert_eq!(
            runtime.start_session(&request).unwrap_err().code(),
            "tn_governed_catalog_update_invalid"
        );
    }
    publish(2, &second);
    assert!(runtime.start_session(&request).is_ok());
    fs::remove_file(dir.path().join("2.json")).unwrap();
    assert!(runtime.start_session(&request).is_ok());
    publish(3, &second);
    assert!(runtime.start_session(&request).is_err());
}

#[test]
fn signed_catalog_requires_the_edition_use_and_reader_keys() {
    for denied in ["none", "use", "policy_revision", "dataset_edition", "authority"] {
        let mut fixture = Fixture::new();
        let mut request: Value = serde_json::from_slice(&fixture.request("calculation")).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let profile = fixture.config.governed_objects.as_mut().unwrap();
        profile.contracts.clear();
        profile.catalog_updates_dir = Some(dir.path().to_owned());
        std::fs::copy(&profile.metadata_store_path, dir.path().join("1.json")).unwrap();
        std::fs::write(
            &profile.metadata_store_path,
            r#"{"policy_revisions":[],"dataset_editions":[],"publications":[]}"#,
        ).unwrap();
        match denied {
            "use" => {
                request["use"]["application"] = json!("other-app");
                profile.use_context = serde_json::from_value(request["use"].clone()).unwrap();
            }
            "authority" => profile.authority_writers = ["did:key:untrusted".into()].into(),
            "none" => {}
            group => std::fs::remove_file(fixture.input_kit(group)).unwrap(),
        }
        let result = GovernedRuntime::from_config(fixture.config)
            .and_then(|runtime| runtime.start_session(&serde_json::to_vec(&request).unwrap()));
        assert_eq!(result.is_ok(), denied == "none", "{denied}");
    }
}
