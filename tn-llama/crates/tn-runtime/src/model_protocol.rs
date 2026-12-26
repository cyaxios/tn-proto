use std::collections::{BTreeMap, BTreeSet};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::error::{AdmissionStage, TnLlamaError};

pub const MODEL_REQUEST_DIGEST_DOMAIN: &[u8] = b"tn.llama.model-request.v1\0";
pub const RENDERED_PROMPT_DIGEST_DOMAIN: &[u8] = b"tn.llama.rendered-prompt.v1\0";

const HASH_KEY_PATTERN: &str = "^hmac-sha256:v1:[0-9a-f]{64}$";
pub(crate) const SYSTEM_CONTENT: &str = "This is a server-governed action interaction. Call exactly one available tool and return no prose. Generate only the requested business arguments and output fields. Governance in the current request applies to every decision; source identities, cryptographic evidence, and authorization are bound by the runtime. The server validates, executes, emits, and releases every action.";

pub(crate) fn governance_presentation(
    plaintext: &BTreeMap<String, Value>,
    commitments: &BTreeMap<String, String>,
    source_object_id: &str,
) -> Result<BTreeMap<String, Value>, TnLlamaError> {
    // Only typed provenance collections are summarized. Policy text, attached
    // contracts, claims, and extension fields retain their authenticated values.
    let mut presentation = plaintext.clone();
    for field in ["dataset_bindings", "source_lineage"] {
        let Some(entries) = plaintext.get(field).and_then(Value::as_array) else {
            continue;
        };
        if entries.len() <= 16 {
            continue;
        }
        let commitment = commitments.get(field).ok_or_else(|| {
            session_error(
                "tn_session_state",
                "verified provenance commitment is unavailable",
            )
        })?;
        presentation.insert(
            field.into(),
            json!({
                "schema":"tn.governance-reference.v1", "source_object_id":source_object_id,
                "field":field, "entry_count":entries.len(), "field_commitment":commitment,
            }),
        );
    }
    Ok(presentation)
}

pub struct ParsedToolCall<'a> {
    pub id: &'a [u8],
    pub name: &'a [u8],
    pub parsed_arguments: &'a [u8],
}

pub struct NativeToolResult<'a> {
    pub call_count: usize,
    pub call: Option<ParsedToolCall<'a>>,
    pub content: &'a [u8],
    pub raw_model_output: &'a [u8],
    pub truncated: bool,
    pub stop_limit: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct AcceptedCall<'a> {
    pub runtime: bool,
    pub id: &'a str,
    pub name: &'a str,
    pub arguments: &'a str,
}

pub(crate) fn determined_tool_call(tools: &[Value]) -> Option<(String, String)> {
    let [tool] = tools else { return None };
    let function = tool.get("function")?.as_object()?;
    let schema = function.get("parameters")?.as_object()?;
    if schema.get("type")? != "object"
        || schema.get("additionalProperties")? != false
        || !schema.get("properties")?.as_object()?.is_empty()
        || schema
            .get("required")
            .is_some_and(|required| !required.as_array().is_some_and(Vec::is_empty))
        || schema.keys().any(|name| {
            !matches!(
                name.as_str(),
                "type"
                    | "properties"
                    | "additionalProperties"
                    | "required"
                    | "description"
                    | "title"
            )
        })
    {
        return None;
    }
    Some((function.get("name")?.as_str()?.to_owned(), "{}".into()))
}

pub(crate) struct DecryptOffer {
    pub governance_hash: Option<String>,
    pub hashes: BTreeMap<String, String>,
}

pub(crate) const FIELD_USE_CONTRACT: &str = "tn.field-use.v1";
pub(crate) const INSPECT_RECORD_CONTRACT: &str = "tn.field-use.inspect-record.v1";
const POLICY_FIELDS: [&str; 4] = [
    "instruction",
    "do_not_use_for",
    "consequences",
    "on_violation_or_error",
];

fn field_use_context(context: &Value) -> bool {
    is_field_use_contract(
        context
            .pointer("/sources/0/governance/use_for")
            .and_then(Value::as_str),
    )
}

pub(crate) fn is_field_use_contract(selector: Option<&str>) -> bool {
    matches!(selector, Some(FIELD_USE_CONTRACT | INSPECT_RECORD_CONTRACT))
}

fn readable_governance(control: &Value) -> Result<String, TnLlamaError> {
    let mut lines = vec!["tn.governance"];
    let context = &control["applicable_source_governance"];
    for source in context["sources"].as_array().into_iter().flatten() {
        let rule = &source["governance"];
        for name in POLICY_FIELDS {
            if let Some(value) = rule[name].as_str() {
                lines.push(value);
            }
        }
    }
    Ok(format!(
        "{}\n\nTN decision context\n{}",
        lines.join("\n"),
        canonical_text(control)?
    ))
}

fn decision_messages(
    user_content: &str,
    mut control: Value,
    separate_governance_message: bool,
) -> Result<Vec<Value>, TnLlamaError> {
    let (system, user) = if separate_governance_message {
        control["message_type"] = json!("tn.governance");
        control["runtime_instruction"] = json!(SYSTEM_CONTENT);
        let content = if field_use_context(&control["applicable_source_governance"]) {
            readable_governance(&control)?
        } else {
            canonical_text(&control)?
        };
        (content, user_content.to_owned())
    } else {
        control["user_request"] = json!(user_content);
        (SYSTEM_CONTENT.to_owned(), canonical_text(&control)?)
    };
    Ok(vec![
        json!({"role": "system", "content": system}),
        json!({"role": "user", "content": user}),
    ])
}

pub(crate) fn decrypt_turn_body(
    user_content: &str,
    encrypted_data: &BTreeMap<String, DecryptOffer>,
    governance_hash: &str,
    governance: &BTreeMap<String, Value>,
    separate_governance_message: bool,
    max_tokens: u32,
) -> Result<Vec<u8>, TnLlamaError> {
    let context = json!(governance);
    let typed = field_use_context(&context);
    let whole = context
        .pointer("/sources/0/governance/use_for")
        .and_then(Value::as_str)
        == Some(INSPECT_RECORD_CONTRACT);
    let mut by_holder = BTreeMap::<&str, BTreeSet<&str>>::new();
    if whole {
        for offer in encrypted_data.values() {
            let holder = offer.governance_hash.as_deref().unwrap_or(governance_hash);
            by_holder
                .entry(holder)
                .or_default()
                .extend(offer.hashes.values().map(String::as_str));
        }
    }
    let encrypted_data = encrypted_data
        .iter()
        .flat_map(|(group, offer)| {
            offer.hashes.iter().map(move |(field, hash)| {
                let mut entry = json!({"group": group, "field": field, "data_hash": hash});
                if let Some(key) = &offer.governance_hash {
                    entry["governance_hash"] = json!(key);
                }
                entry
            })
        })
        .collect::<Vec<_>>();
    let (governance_parameter, data_parameter) = if typed {
        let keys: BTreeSet<_> = std::iter::once(governance_hash)
            .chain(
                encrypted_data
                    .iter()
                    .filter_map(|entry| entry["governance_hash"].as_str()),
            )
            .collect();
        let hashes: BTreeSet<_> = encrypted_data
            .iter()
            .filter_map(|entry| entry["data_hash"].as_str())
            .collect();
        (
            json!({"type":"string","enum":keys}),
            json!({"type":"string","enum":hashes}),
        )
    } else {
        let parameter = json!({"type":"string","pattern":HASH_KEY_PATTERN});
        (parameter.clone(), parameter)
    };
    let mut control = json!({
        "phase": "decrypt",
        "encrypted_data": encrypted_data,
        "governance_hash": governance_hash,
        "applicable_source_governance": governance,
        "output_instruction": "The data is encrypted and you can decrypt it. Call decrypt_value. Copy governance_hash exactly. Copy into data_hashes the data_hash of each encrypted_data entry you need. An entry that names its own governance_hash is governed by another object; decrypt it in a call that passes that governance_hash.",
    });
    if typed {
        control["output_instruction"] = json!("Call decrypt_value. Select the governance hash and data hashes from the offered fields. If no field is needed, select the direct governance_hash and an empty data_hashes array. For supplied fields, use the governance hash of their holder.");
    }
    let data_hashes = if whole {
        let mut choices = vec![json!([])];
        choices.extend(
            by_holder
                .values()
                .filter(|hashes| !hashes.is_empty())
                .map(|hashes| json!(hashes)),
        );
        json!({"type":"array","enum":choices})
    } else {
        json!({"type":"array","items":data_parameter,"minItems":if typed { 0 } else { 1 },"uniqueItems":true})
    };
    let mut body = json!({
        "cache_prompt": false,
        "max_tokens": max_tokens,
        "messages": decision_messages(user_content, control, typed || separate_governance_message)?,
        "n": 1,
        "n_cache_reuse": 0,
        "parallel_tool_calls": false,
        "reasoning_effort": "none",
        "stream": false,
        "temperature": 0,
        "tool_choice": "required",
        "tools": [{
            "type": "function",
            "function": {
                "name": "decrypt_value",
                "description": "Decrypt governed data using the hash key of its governance object and the hash keys of the encrypted data.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "governance_hash": governance_parameter,
                        "data_hashes": data_hashes
                    },
                    "required": ["governance_hash", "data_hashes"],
                    "additionalProperties": false
                }
            }
        }]
    });
    if typed {
        body["tn_single_call"] = json!(true);
    }
    canonical_value(&body)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn governed_object_action_body(
    user_content: &str,
    selected: &BTreeMap<String, Value>,
    governance_hash: &str,
    decrypt_call: AcceptedCall<'_>,
    governance: &BTreeMap<String, Value>,
    report_policy: Option<&tn_core::governed::Governance>,
    attributions: &[String],
    source_object_id: &str,
    action: &str,
    tools: Vec<Value>,
    tool_exchanges: &[ToolExchange<'_>],
    separate_governance_message: bool,
    answer_reasoning_tokens: u32,
    max_tokens: u32,
) -> Result<Vec<u8>, TnLlamaError> {
    let required_tools = tools
        .iter()
        .filter(|tool| tool["function"]["name"] != "emit_governed_record")
        .map(|tool| tool["function"]["name"].clone())
        .collect::<Vec<_>>();
    let typed = field_use_context(&json!(governance));
    let emission = if typed || separate_governance_message {
        "submit the result using the offered tool"
    } else {
        "write report_html only"
    };
    let control = json!({
        "phase":"governed_action",
        "applicable_source_governance":governance, "required_attributions":attributions,
        "source_object_id":source_object_id, "operation":action,
        "required_tools":required_tools,
        "additional_report_contract": report_policy.map(|policy| json!({"governed_by":policy.governed_by(),"fields":policy.fields()})),
        "output_instruction":format!("Call the required tools using the business arguments in their schemas. The runtime binds each invocation to the admitted source and authorized action. When emission is offered, {emission} and use the authenticated tool results when relevant. The runtime retains and signs every inherited contract, dataset binding, exact input source, and accepted tool publication.")
    });
    let mut messages =
        decision_messages(user_content, control, typed || separate_governance_message)?;
    messages.extend([
        assistant_call_message(decrypt_call),
        json!({"role":"tool", "tool_call_id":decrypt_call.id, "content":canonical_text(&json!({
            "data":selected, "governance_hash":governance_hash,
        }))?}),
    ]);
    for exchange in tool_exchanges {
        if exchange.call.runtime {
            messages.push(runtime_result_message(exchange.call, exchange.result));
            continue;
        }
        messages.push(assistant_call_message(exchange.call));
        messages.push(
            json!({"role":"tool", "tool_call_id":exchange.call.id, "content":exchange.result}),
        );
    }
    let mut body = json!({
        "cache_prompt":false, "max_tokens":max_tokens, "n":1, "n_cache_reuse":0,
        "parallel_tool_calls":false, "reasoning_effort":"none", "stream":false, "temperature":0, "tool_choice":"required",
        "messages":messages,
        "tools":tools
    });
    if typed {
        body["tn_single_call"] = json!(true);
        if answer_reasoning_tokens > 0 && required_tools.is_empty() {
            body["reasoning_effort"] = json!("medium");
            body["reasoning_budget_tokens"] = json!(answer_reasoning_tokens);
            body["chat_template_kwargs"] = json!({"enable_thinking":true});
        }
    }
    canonical_value(&body)
}

pub(crate) fn emission_field(separate_governance_message: bool) -> &'static str {
    if separate_governance_message {
        "result_text"
    } else {
        "report_html"
    }
}

pub(crate) fn native_report_tool(separate_governance_message: bool) -> Value {
    let field = emission_field(separate_governance_message);
    let description = if separate_governance_message {
        "Submit the result in the format specified by the authenticated source governance."
    } else {
        "Submit report content for native governed release. Write report_html with only these HTML elements and no attributes, styles, or scripts: html, head, title, body, p, div, span, br, h1, h2, h3, h4, ul, ol, li, strong, b, em, i, code, pre, table, thead, tbody, tr, th, td."
    };
    json!({"type":"function","function":{"name":"emit_governed_record",
        "description":description,
        "parameters":{"type":"object","properties":{(field):{"type":"string","minLength":1}},
            "required":[field],"additionalProperties":false}}})
}

pub(crate) fn field_use_tool(opened: &BTreeSet<String>) -> Value {
    let fields = if opened.is_empty() {
        json!({"type":"array","items":{"type":"string"},"maxItems":0})
    } else {
        json!({"type":"array","items":{"type":"string","enum":opened},"uniqueItems":true})
    };
    json!({"type":"function","function":{
        "name":"emit_governed_record","description":"Submit the result under the authenticated source governance.",
        "parameters":{"type":"object","properties":{
            "answer":{"anyOf":[{"type":"number"},{"type":"string","minLength":1}]},
            "used_fields": fields
        },"required":["answer","used_fields"],"additionalProperties":false}
    }})
}

pub(crate) struct ToolExchange<'a> {
    pub call: AcceptedCall<'a>,
    pub result: &'a str,
}

fn runtime_result_message(call: AcceptedCall<'_>, result: &str) -> Value {
    json!({"role":"user", "content": json!({
        "runtime_action": call.name, "action_id": call.id,
        "arguments": serde_json::from_str::<Value>(call.arguments).expect("validated arguments"),
        "result": serde_json::from_str::<Value>(result).expect("runtime result JSON"),
    }).to_string()})
}

fn assistant_call_message(call: AcceptedCall<'_>) -> Value {
    json!({
        "role": "assistant",
        "tool_calls": [{
            "id": call.id,
            "type": "function",
            "function": {"name": call.name, "arguments": call.arguments}
        }]
    })
}

pub(crate) fn governance_context_digest(
    context: &BTreeMap<String, Value>,
) -> Result<String, TnLlamaError> {
    Ok(digest_bytes(
        b"tn.llama.governance-context.v1\0",
        &canonical_value(&json!(context))?,
    ))
}

pub(crate) fn digest_bytes(domain: &[u8], bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

pub(crate) fn model_request_digest(body: &[u8]) -> String {
    digest_bytes(MODEL_REQUEST_DIGEST_DOMAIN, body)
}

pub(crate) fn rendered_prompt_digest(prompt: &[u8]) -> String {
    digest_bytes(RENDERED_PROMPT_DIGEST_DOMAIN, prompt)
}

fn canonical_value(value: &Value) -> Result<Vec<u8>, TnLlamaError> {
    tn_core::canonical::canonical_bytes(value).map_err(|_| {
        session_error(
            "tn_session_state",
            "model request could not be canonically serialized",
        )
    })
}

pub(crate) fn canonical_text(value: &Value) -> Result<String, TnLlamaError> {
    String::from_utf8(canonical_value(value)?).map_err(|_| {
        session_error(
            "tn_session_state",
            "canonical model control data is not UTF-8",
        )
    })
}

pub(crate) fn session_error(code: &'static str, message: &'static str) -> TnLlamaError {
    TnLlamaError::new(code, AdmissionStage::Session, message)
}

#[cfg(test)]
mod presentation_tests {
    use super::*;

    #[test]
    fn a_signed_selector_presents_the_readable_rule_and_limits_opening_to_the_offered_hashes() {
        let rule = "If you use a protected field, disclose its name.";
        let governance = BTreeMap::from([(
            "sources".into(),
            json!([{
                "governance":{"instruction":rule,"use_for":FIELD_USE_CONTRACT}
            }]),
        )]);
        let offers = BTreeMap::from([(
            "inputs".into(),
            DecryptOffer {
                governance_hash: None,
                hashes: BTreeMap::from([("units".into(), "field-hash".into())]),
            },
        )]);
        let bytes = decrypt_turn_body(
            "Compute the total.",
            &offers,
            "policy-hash",
            &governance,
            false,
            64,
        )
        .unwrap();
        let request: Value = serde_json::from_slice(&bytes).unwrap();
        let messages = &request["messages"];
        assert!(messages[0]["content"]
            .as_str()
            .unwrap()
            .starts_with(&format!("tn.governance\n{rule}\n\nTN decision context\n")));
        assert_eq!(messages[1]["content"], "Compute the total.");
        let schema = &request["tools"][0]["function"]["parameters"]["properties"];
        assert_eq!(schema["governance_hash"]["enum"], json!(["policy-hash"]));
        assert_eq!(
            schema["data_hashes"]["items"]["enum"],
            json!(["field-hash"])
        );
        assert_eq!(schema["data_hashes"]["minItems"], 0);
        assert_eq!(request["tn_single_call"], true);
        assert_eq!(request["reasoning_effort"], "none");
        let emit = field_use_tool(&BTreeSet::from(["units".into()]));
        let arguments = &emit["function"]["parameters"];
        assert_eq!(arguments["required"], json!(["answer", "used_fields"]));
        assert_eq!(
            arguments["properties"]["used_fields"]["items"]["enum"],
            json!(["units"])
        );
        assert!(!emit.to_string().contains(rule));
        let decrypt = AcceptedCall {
            runtime: false,
            id: "selection",
            name: "decrypt_value",
            arguments: "{}",
        };
        let body = governed_object_action_body(
            "Compute the total.",
            &BTreeMap::new(),
            "policy-hash",
            decrypt,
            &governance,
            None,
            &[],
            "source",
            "calculate",
            vec![emit],
            &[],
            false,
            112,
            256,
        )
        .unwrap();
        let final_turn: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(final_turn["tn_single_call"], true);
        assert_eq!(final_turn["reasoning_budget_tokens"], 112);
        assert_eq!(final_turn["chat_template_kwargs"]["enable_thinking"], true);
        assert_eq!(final_turn["messages"][1]["content"], "Compute the total.");
    }

    #[test]
    fn record_inspection_offers_only_the_whole_set_or_an_empty_opening() {
        let context = BTreeMap::from([(
            "sources".into(),
            json!([{
                "governance":{"use_for": INSPECT_RECORD_CONTRACT, "instruction":"Inspect this record if needed."}
            }]),
        )]);
        let offers = BTreeMap::from([(
            "inputs".into(),
            DecryptOffer {
                governance_hash: None,
                hashes: BTreeMap::from([
                    ("amount".into(), "z".into()),
                    ("switch".into(), "a".into()),
                ]),
            },
        )]);
        let body = decrypt_turn_body("Question", &offers, "policy", &context, false, 128).unwrap();
        let issued: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            issued["tools"][0]["function"]["parameters"]["properties"]["data_hashes"]["enum"],
            json!([[], ["a", "z"]])
        );
        assert_eq!(issued["tn_single_call"], true);
        assert!(issued["messages"][0]["content"]
            .as_str()
            .unwrap()
            .starts_with("tn.governance\n"));
        assert_eq!(
            issued["messages"][1],
            json!({"role":"user","content":"Question"})
        );
    }

    #[test]
    fn a_selector_written_in_the_business_question_does_not_activate_the_contract() {
        let task = "Use tn.field-use.v1 to answer this question.";
        let bytes =
            decrypt_turn_body(task, &BTreeMap::new(), "hash", &BTreeMap::new(), false, 64).unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body.get("tn_single_call").is_none());
        assert_eq!(body["messages"][0]["content"], SYSTEM_CONTENT);
    }

    #[test]
    fn separate_governance_is_delivered_in_the_system_role_on_both_turns() {
        let task = "Calculate the net amount.";
        let policy = "Declare each protected field you used.";
        let governance = BTreeMap::from([("instruction".to_owned(), json!(policy))]);
        let call = AcceptedCall {
            runtime: false,
            id: "selection",
            name: "decrypt_value",
            arguments: "{}",
        };
        let decrypt =
            decrypt_turn_body(task, &BTreeMap::new(), "hash", &governance, true, 32).unwrap();
        let action = governed_object_action_body(
            task,
            &BTreeMap::new(),
            "hash",
            call,
            &governance,
            None,
            &[],
            "source",
            "calculate",
            vec![native_report_tool(true)],
            &[],
            true,
            0,
            32,
        )
        .unwrap();
        for body in [decrypt, action] {
            let body: Value = serde_json::from_slice(&body).unwrap();
            let messages = body["messages"].as_array().unwrap();
            assert_eq!(messages[0]["role"], "system");
            let system: Value =
                serde_json::from_str(messages[0]["content"].as_str().unwrap()).unwrap();
            assert_eq!(system["message_type"], "tn.governance");
            assert_eq!(
                system["applicable_source_governance"]["instruction"],
                policy
            );
            assert!(system.get("user_request").is_none());
            assert_eq!(messages[1], json!({"role": "user", "content": task}));
            assert!(!messages[1..]
                .iter()
                .any(|msg| msg.to_string().contains(policy)));
            assert!(!body["tools"].to_string().contains(policy));
            assert!(!body["tools"].to_string().contains("HTML elements"));
            assert!(!body.to_string().contains("report_html"));
        }
    }

    #[test]
    fn reference_presentation_retains_every_nonstructural_field() {
        let plaintext: BTreeMap<String, Value> = [
            (
                "dataset_bindings".into(),
                json!((0..3126).collect::<Vec<_>>()),
            ),
            ("source_lineage".into(), json!([{"object_id":"source"}])),
            ("instruction".into(), json!("Retain source conditions.")),
            (
                "attached_policies".into(),
                json!([{"fields":{"use_for":"Research"}}]),
            ),
            (
                "claims".into(),
                json!([{"issuer":"authority", "statement":"Review first"}]),
            ),
            ("custom_condition".into(), json!({"purpose":"analysis"})),
        ]
        .into();
        let commitments = plaintext
            .keys()
            .map(|name| (name.clone(), format!("hash:{name}")))
            .collect();
        let presented = governance_presentation(&plaintext, &commitments, "sha256:input").unwrap();
        for (name, value) in &plaintext {
            if name != "dataset_bindings" {
                assert_eq!(&presented[name], value);
            }
        }
        assert_eq!(presented["dataset_bindings"]["entry_count"], 3126);
        assert_eq!(
            presented["dataset_bindings"]["source_object_id"],
            "sha256:input"
        );
        assert_eq!(
            presented["dataset_bindings"]["field_commitment"],
            "hash:dataset_bindings"
        );
        assert!(serde_json::to_vec(&presented).unwrap().len() < 1000);
        assert_eq!(
            plaintext["dataset_bindings"].as_array().unwrap().len(),
            3126
        );
    }
}

#[cfg(test)]
mod determined_actions {
    use super::*;

    fn tool(name: &str, parameters: Value) -> Value {
        json!({"type":"function", "function":{"name":name,"parameters":parameters}})
    }

    #[test]
    fn a_required_parameterless_call_is_determined_by_its_schema() {
        let parameters = json!({"type":"object","properties":{},"additionalProperties":false});
        for name in ["register_review", "retain_receipt", "record_dispatch"] {
            assert_eq!(
                determined_tool_call(&[tool(name, parameters.clone())]),
                Some((name.into(), "{}".into()))
            );
        }
    }

    #[test]
    fn alternative_actions_business_arguments_and_unknown_constraints_require_decisions() {
        let empty = json!({"type":"object","properties":{},"additionalProperties":false});
        assert!(determined_tool_call(&[
            tool("first", empty.clone()),
            tool("second", empty.clone())
        ])
        .is_none());
        for schema in [
            json!({"type":"object","properties":{"purpose":{"type":"string"}},"required":["purpose"],"additionalProperties":false}),
            json!({"type":"object","properties":{"comment":{"type":"string"}},"additionalProperties":false}),
            json!({"type":"object","properties":{}}),
            json!({"type":"object","properties":{},"additionalProperties":true}),
            json!({"type":"object","properties":{},"additionalProperties":false,"minProperties":1}),
            json!({"type":"object","properties":{},"additionalProperties":false,"required":["missing"]}),
            json!({"type":"object","properties":{},"additionalProperties":false,"$ref":"#/$defs/arguments"}),
        ] {
            assert!(determined_tool_call(&[tool("action", schema)]).is_none());
        }
        assert!(determined_tool_call(&[native_report_tool(false)]).is_none());
        assert!(determined_tool_call(&[]).is_none());
    }
}
