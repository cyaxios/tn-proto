//! Check report routing and section obligations before exposing a model turn.
use crate::governed_input::refused;
use crate::{AcceptedGovernedRequest, GovernedInputConfig, ReportContract, TnLlamaError};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use tn_core::governed::AdmittedRoute;
use tn_policy::{Decision, Evaluator};

const RULES: &[u8] = include_bytes!("report_policy.wasm");

#[derive(Clone)]
pub(crate) struct ReportPolicy(Evaluator);

impl ReportPolicy {
    pub fn new(
        config: &GovernedInputConfig,
        contract: &ReportContract,
    ) -> Result<Self, TnLlamaError> {
        let mut sections = Map::new();
        for group in &contract.allowed_input_sections {
            let rule = contract.section_rules.get(group);
            sections.insert(
                group.clone(),
                json!({
                    "propagate": rule.is_none_or(|rule| rule.propagate_source_governance),
                    "tool": rule.and_then(|rule| rule.required_tool.as_deref()),
                    "attribution": rule.and_then(|rule| rule.required_attribution.as_deref()),
                }),
            );
        }
        Self::load(json!({
            "use": config.use_context,
            "destinations": config.destinations,
            "sections": sections,
        }))
    }

    fn load(profile: Value) -> Result<Self, TnLlamaError> {
        let data = json!({"profile": profile}).to_string();
        Evaluator::new(RULES, data.as_bytes(), Some("tn/llama/decision"))
            .map(Self)
            .map_err(|_| refused("tn_report_policy_invalid"))
    }

    pub fn admit(
        &self,
        request: &AcceptedGovernedRequest,
        route: &AdmittedRoute,
    ) -> Result<(), TnLlamaError> {
        let result = self.evaluate(request, route, "admit", &BTreeSet::new(), false)?;
        require_actions(result, &[])
    }

    pub fn open(
        &self,
        request: &AcceptedGovernedRequest,
        route: &AdmittedRoute,
        groups: &BTreeSet<String>,
        field_use: bool,
        contract: &ReportContract,
    ) -> Result<(), TnLlamaError> {
        let result = self.evaluate(request, route, "open", groups, field_use)?;
        require_actions(result, &required_actions(groups, contract))
    }

    fn evaluate(
        &self,
        request: &AcceptedGovernedRequest,
        route: &AdmittedRoute,
        stage: &str,
        groups: &BTreeSet<String>,
        field_use: bool,
    ) -> Result<Decision, TnLlamaError> {
        let limits = route
            .stops()
            .map(|(stop, _)| stop.governance().allowed_destinations())
            .collect::<tn_core::Result<Vec<_>>>()
            .map_err(|_| refused("tn_report_policy_denied"))?;
        let input = json!({
            "use": request.use_context, "destination": request.destination,
            "limits": limits, "stage": stage, "groups": groups, "field_use": field_use,
        });
        self.0
            .decide(input.to_string().as_bytes())
            .map_err(|_| refused("tn_report_policy_denied"))
    }
}

// Match exactly the actions implemented by native publication, tool dispatch and attribution.
fn required_actions(groups: &BTreeSet<String>, contract: &ReportContract) -> Vec<Value> {
    let mut actions = vec![json!({"action": "propagate_governance"})];
    let mut credits = Vec::new();
    for group in groups {
        let Some(rule) = contract.section_rules.get(group) else {
            continue;
        };
        if let Some(name) = &rule.required_tool {
            actions.push(json!({"action": "execute_tool", "group": group, "name": name}));
        }
        if let Some(text) = &rule.required_attribution {
            credits.push(json!({"action": "require_attribution", "group": group, "text": text}));
        }
    }
    actions.extend(credits);
    actions
}

fn require_actions(decision: Decision, required: &[Value]) -> Result<(), TnLlamaError> {
    let actions =
        serde_json::to_value(decision.actions).map_err(|_| refused("tn_report_policy_denied"))?;
    if decision.allow && actions.as_array().is_some_and(|items| items == required) {
        return Ok(());
    }
    Err(refused("tn_report_policy_denied"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> ReportPolicy {
        ReportPolicy::load(json!({
            "use": {"application": "reports", "operation": "summarize", "purpose": "monthly"},
            "destinations": ["desk"],
            "sections": {
                "finance": {"propagate": true, "attribution": "Credit", "tool": "log"},
                "public": {"propagate": true, "attribution": null, "tool": null},
                "private": {"propagate": false, "attribution": null, "tool": null},
            },
        }))
        .unwrap()
    }

    fn input() -> Value {
        json!({
            "use": {"application": "reports", "operation": "summarize", "purpose": "monthly"},
            "destination": "desk",
            "stage": "open",
            "groups": ["finance"],
            "limits": [null, ["desk", "board"], ["desk"]]
        })
    }

    fn decide(input: &Value) -> Decision {
        policy().0.decide(input.to_string().as_bytes()).unwrap()
    }

    #[test]
    fn governance_presentation_requires_every_signed_destination_limit() {
        let mut request = input();
        request["stage"] = json!("admit");
        request["groups"] = json!([]);
        assert!(require_actions(decide(&request), &[]).is_ok());
        request["limits"][1] = json!(["board"]);
        assert!(!decide(&request).allow);
        request["limits"] = json!([]);
        assert!(!decide(&request).allow);
    }

    #[test]
    fn wrong_use_destination_or_sections_deny_opening() {
        for (field, value) in [
            ("groups", json!(["finance", "unknown"])),
            ("groups", json!(["private"])),
            ("stage", json!("other")),
            ("destination", json!("board")),
            ("limits", json!([null, ["board"]])),
        ] {
            let mut request = input();
            request[field] = value;
            assert!(!decide(&request).allow);
        }
        let mut request = input();
        request["use"]["purpose"] = json!("advertise");
        assert!(!decide(&request).allow);
    }

    #[test]
    fn only_selected_sections_require_their_exact_native_actions() {
        let mut request = input();
        let expected = [
            json!({"action": "propagate_governance"}),
            json!({"action": "execute_tool", "group": "finance", "name": "log"}),
            json!({"action": "require_attribution", "group": "finance", "text": "Credit"}),
        ];
        assert!(require_actions(decide(&request), &expected).is_ok());
        assert!(require_actions(decide(&request), &expected[..2]).is_err());
        request["groups"] = json!(["public"]);
        assert!(require_actions(decide(&request), &expected[..1]).is_ok());
        assert!(require_actions(decide(&request), &expected).is_err());
        request["groups"] = json!([]);
        assert!(!decide(&request).allow);
        request["field_use"] = json!(true);
        assert!(require_actions(decide(&request), &expected[..1]).is_ok());
    }
}
