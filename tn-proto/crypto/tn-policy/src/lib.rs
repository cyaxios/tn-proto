//! In-process OPA decisions for TN integrations. Only load reviewed policy artifacts.
mod guest;

use guest::Guest;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use wasmi::{Config, Engine, Module};

const MAX_MODULE: usize = 4 * 1024 * 1024;
const MAX_DOCUMENT: usize = 4 * 1024 * 1024;
const CACHE_CAPACITY: usize = 8;
type DigestBytes = [u8; 32];
static MODULES: Mutex<VecDeque<(DigestBytes, Module)>> = Mutex::new(VecDeque::new());

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid OPA artifact: {0}")]
    Artifact(&'static str),
    #[error("OPA policy exceeded its instruction budget")]
    Budget,
    #[error("OPA execution failed")]
    Execution,
    #[error("invalid OPA request or data")]
    Document,
    #[error("invalid OPA decision")]
    Decision,
}

impl From<wasmi::Error> for Error {
    fn from(err: wasmi::Error) -> Self {
        if err.as_trap_code() == Some(wasmi::core::TrapCode::OutOfFuel) {
            return Self::Budget;
        }
        Self::Execution
    }
}

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub allow: bool,
    pub reason: String,
    #[serde(default)]
    pub actions: Vec<Action>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Action {
    pub action: String,
    #[serde(flatten)]
    pub parameters: Map<String, Value>,
}

fn decision(bytes: &[u8]) -> Result<Decision> {
    let [mut output]: [Map<String, Value>; 1] =
        serde_json::from_slice(bytes).map_err(|_| Error::Decision)?;
    let Some(value @ Value::Object(_)) = output.remove("result") else {
        return Err(Error::Decision);
    };
    if !output.is_empty() {
        return Err(Error::Decision);
    }
    let result: Decision = serde_json::from_value(value).map_err(|_| Error::Decision)?;
    if result.actions.iter().any(|a| a.action.trim().is_empty()) {
        return Err(Error::Decision);
    }
    Ok(result)
}

fn validate_object(bytes: &[u8]) -> Result<()> {
    if bytes.len() > MAX_DOCUMENT || !matches!(serde_json::from_slice(bytes), Ok(Value::Object(_)))
    {
        return Err(Error::Document);
    }
    Ok(())
}

fn compile(wasm: &[u8]) -> Result<Module> {
    if wasm.len() > MAX_MODULE {
        return Err(Error::Artifact("module exceeds size limit"));
    }
    let digest: DigestBytes = Sha256::digest(wasm).into();
    let cache = MODULES.lock().map_err(|_| Error::Execution)?;
    if let Some((_, module)) = cache.iter().find(|(key, _)| key == &digest) {
        return Ok(module.clone());
    }
    drop(cache);
    let mut config = Config::default();
    config.consume_fuel(true).wasm_multi_memory(false);
    let engine = Engine::new(&config);
    let module = Module::new(&engine, wasm).map_err(|_| Error::Artifact("invalid Wasm module"))?;
    let mut cache = MODULES.lock().map_err(|_| Error::Execution)?;
    if let Some((_, existing)) = cache.iter().find(|(key, _)| key == &digest) {
        return Ok(existing.clone());
    }
    if cache.len() == CACHE_CAPACITY {
        cache.pop_front();
    }
    cache.push_back((digest, module.clone()));
    Ok(module)
}

/// The module is shared. Data belongs to one evaluator and working memory to one call.
#[derive(Clone)]
pub struct Evaluator {
    module: Module,
    data: Arc<[u8]>,
    entrypoint: i32,
}

impl Evaluator {
    pub fn new(wasm: &[u8], data: &[u8], entrypoint: Option<&str>) -> Result<Self> {
        validate_object(data)?;
        let module = compile(wasm)?;
        let entrypoint = Guest::new(&module)?.entrypoint(entrypoint)?;
        Ok(Self {
            module,
            data: data.into(),
            entrypoint,
        })
    }

    pub fn decide(&self, input: &[u8]) -> Result<Decision> {
        validate_object(input)?;
        let mut guest = Guest::new(&self.module)?;
        let bytes = guest.evaluate(self.entrypoint, &self.data, input)?;
        decision(bytes)
    }

    pub fn decide_json(&self, input: &[u8]) -> Result<String> {
        serde_json::to_string(&self.decide(input)?).map_err(|_| Error::Decision)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_settlement_rule_loads_and_denies_empty_input() {
        let module = include_bytes!("../../../python/examples/governed_outbox.wasm");
        let policy = Evaluator::new(module, b"{}", Some("tn/settlement/decision")).unwrap();
        assert!(!policy.decide(b"{}").unwrap().allow);
        assert!(Evaluator::new(module, b"{}", Some("not/a/rule")).is_err());
    }

    #[test]
    fn oversized_documents_are_refused_before_execution() {
        let mut input = vec![b' '; MAX_DOCUMENT + 1];
        input[..2].copy_from_slice(b"{}");
        assert!(matches!(validate_object(&input), Err(Error::Document)));
        assert!(validate_object(&input[..MAX_DOCUMENT]).is_ok());
    }

    #[test]
    fn only_one_strict_decision_is_accepted() {
        for invalid in [
            "[]",
            "{}",
            "[{},{}]",
            r#"[{"result":[true,"ok"]}]"#,
            r#"[{"result":{"allow":true,"reason":"ok","actions":null}}]"#,
            r#"[{"result":{"allow":true,"reason":"ok","extra":42}}]"#,
            r#"[{"result":{"allow":true,"reason":"ok","actions":[{"action":" "}]}}]"#,
        ] {
            assert!(decision(invalid.as_bytes()).is_err());
        }
        let report = br#"[{"result":{"allow":true,"reason":"ok","actions":[{"action":"mask","field":"name"}]}}]"#;
        assert_eq!(
            decision(report).unwrap().actions[0].parameters["field"],
            "name"
        );
    }
}
