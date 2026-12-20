//! Temporary keys and output configuration for native session tests.
use std::fs;
use std::path::Path;
use serde_json::json;
use sha2::{Sha256,Digest};
use tempfile::TempDir;
use tn_core::DeviceKey;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub struct RealTnFixture {
    pub temp: TempDir,
}

pub fn build_real_tn_fixture() -> Result<RealTnFixture> {
    let temp = tempfile::tempdir()?;
    let out = temp.path();
    fs::create_dir_all(out.join("raw-trace"))?;
    fs::write(out.join("audit.ndjson"), [])?;
    fs::write(out.join("input.index.key"), DeviceKey::generate().private_bytes())?;
    let output = prepare_output(out)?;
    let mut config = json!({
        "version":"tn.llama.runtime.v2",
        "writer_authority":"group_capability",
        "expected_event_type":"calculation.result",
        "allowed_input_groups":["finance","audit"],
        "report_contract":{
            "allowed_input_sections":["finance"],"output_event_type":"portfolio.report",
            "output_public_section":"default","operation":"generate_report","section_rules":{},
            "output_policy":{
                "instruction":"Generate only the configured derived report.",
                "use_for":"Creating the governed HTML report requested by the user.",
                "do_not_use_for":"Any ungoverned output or unrelated purpose.",
                "consequences":"Reject the report and release no output when validation fails.",
                "on_violation_or_error":"Abort the governed session and record the failing gate."
            }
        },
        "input_index_key_path":out.join("input.index.key"),
        "ceremony_id":"cer_governed_input","governance_group":"tn.agents","input_index_epoch":0,
        "audit_path":out.join("audit.ndjson"),"raw_trace_dir":out.join("raw-trace"),
        "build_id":"tn-fixture","llama_source_revision":"3f545beccee69d9975f466ec7e45fd9aacd8ba90",
        "model_sha256":"9a7bed0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        "binary_sha256":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "max_request_bytes":1048576,"max_message_bytes":16384,"max_active_sessions":1,
        "max_chain_namespaces":8,"final_max_tokens":2048
    });
    config.as_object_mut().unwrap().extend(output.as_object().unwrap().clone());
    fs::write(out.join("runtime-config.json"), serde_json::to_vec(&config)?)?;
    Ok(RealTnFixture { temp })
}

fn prepare_output(out: &Path) -> Result<serde_json::Value> {
    let root = out.join("output-writer");
    let keys = root.join(".tn/keys");
    let reader = out.join("output-reader");
    fs::create_dir_all(&keys)?;
    fs::create_dir_all(root.join(".tn/logs"))?;
    fs::create_dir_all(root.join(".tn/config"))?;
    fs::create_dir_all(&reader)?;
    let device = DeviceKey::generate();
    let seed = device.private_bytes();
    let master = derive_fixture_secret(&seed,b"output-index-master");
    fs::write(keys.join("local.private"),seed)?;
    fs::write(keys.join("index_master.key"),master)?;
    fs::write(out.join("output.index.key"),master)?;
    fs::write(root.join(".tn/config/agents.md"), include_str!("output-agents.txt"))?;
    let mut groups=serde_json::Map::new();
    for name in ["default","tn.agents"] {
        let mut state=tn_btn::PublisherState::setup_with_seed(
            tn_btn::Config,derive_fixture_secret(&seed,name.as_bytes()))?;
        let kit=state.mint()?.to_bytes();
        fs::write(keys.join(format!("{name}.btn.state")),state.to_bytes())?;
        fs::write(keys.join(format!("{name}.btn.mykit")),&kit)?;
        fs::write(reader.join(format!("{name}.btn.mykit")),kit)?;
        groups.insert(name.to_owned(),json!({"policy":"private","cipher":"btn",
          "recipients":[{"recipient_identity":device.did()}],"index_epoch":0}));
    }
    let id=format!("cer_tn_llama_output_{}",&hex::encode(Sha256::digest(seed))[..16]);
    let config=json!({"ceremony":{"id":id,"cipher":"btn","mode":"local"},
      "device":{"device_identity":device.did()},"keystore":{"path":"./.tn/keys"},
      "logs":{"path":"./.tn/logs/output.ndjson"},"groups":groups});
    fs::write(root.join("tn.yaml"),serde_json::to_vec(&config)?)?;
    Ok(json!({"output_tn_config_path":root.join("tn.yaml"),"output_reader_key_dir":reader,
      "output_index_key_path":out.join("output.index.key"),"output_ceremony_id":id,
      "output_governance_group":"tn.agents","output_index_epoch":0}))
}

fn derive_fixture_secret(seed: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"tn.llama.fixture-secret.v1\0");
    hasher.update(domain);
    hasher.update(seed);
    hasher.finalize().into()
}
