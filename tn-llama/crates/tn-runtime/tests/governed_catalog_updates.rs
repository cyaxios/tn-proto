mod governed_support;
mod support;

use governed_support::Fixture;
use serde_json::json;
use std::fs;

#[test]
fn a_running_reader_accepts_a_signed_catalog_after_a_rejected_batch() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new();
    let request = fixture.request("calculation");
    let profile = fixture.config.governed_objects.as_mut().unwrap();
    profile.contracts.clear();
    profile.catalog_updates_dir = Some(dir.path().to_owned());
    let signed = fs::read(&profile.metadata_store_path).unwrap();
    let empty = json!({"policy_revisions": [], "dataset_editions": [], "publications": []});
    fs::write(&profile.metadata_store_path, empty.to_string()).unwrap();
    let (_keys, runtime) = fixture.runtime();
    assert!(runtime.start_session(&request).is_err());

    let first = dir.path().join("1.json");
    let mut rejected: serde_json::Value = serde_json::from_slice(&signed).unwrap();
    rejected["action_records"] = json!(["unrelated"]);
    fs::write(&first, rejected.to_string()).unwrap();
    assert_eq!(
        runtime.start_session(&request).unwrap_err().code(),
        "tn_governed_catalog_update_invalid"
    );

    fs::write(&first, signed).unwrap();
    assert!(runtime.start_session(&request).is_ok());
    fs::remove_file(first).unwrap();
    assert!(runtime.start_session(&request).is_ok());
}

#[test]
fn invalid_update_keeps_the_sequence_number_and_last_signed_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new();
    let request = fixture.request("calculation");
    let profile = fixture.config.governed_objects.as_mut().unwrap();
    profile.contracts.clear();
    profile.catalog_updates_dir = Some(dir.path().to_owned());
    let (_keys, runtime) = fixture.runtime();
    let first = dir.path().join("1.json");
    fs::write(dir.path().join("2.json"), b"{}").unwrap();

    for payload in [
        r#"{"policy_revisions":[],"dataset_editions":[],"publications":[]}"#,
        r#"{"publications":[],"publications":[]}"#,
        r#"{"policy_revisions":["unfinished"#,
    ] {
        fs::write(&first, payload).unwrap();
        assert_eq!(
            runtime.start_session(&request).unwrap_err().code(),
            "tn_governed_catalog_update_invalid"
        );
    }

    fs::remove_file(first).unwrap();
    assert!(runtime.start_session(&request).is_ok());
}

#[test]
fn catalog_batch_must_be_a_regular_file_within_the_size_limit() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new();
    let request = fixture.request("calculation");
    let profile = fixture.config.governed_objects.as_mut().unwrap();
    profile.contracts.clear();
    profile.catalog_updates_dir = Some(dir.path().to_owned());
    let (_keys, runtime) = fixture.runtime();
    let first = dir.path().join("1.json");
    fs::create_dir(&first).unwrap();
    assert_eq!(
        runtime.start_session(&request).unwrap_err().code(),
        "tn_governed_catalog_update_invalid"
    );
    fs::remove_dir(&first).unwrap();
    fs::File::create(&first)
        .unwrap()
        .set_len(16 * 1024 * 1024 + 1)
        .unwrap();
    assert_eq!(
        runtime.start_session(&request).unwrap_err().code(),
        "tn_governed_catalog_update_invalid"
    );
    fs::remove_file(first).unwrap();
    assert!(runtime.start_session(&request).is_ok());
}
