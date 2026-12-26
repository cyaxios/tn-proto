//! Report emission: accepted markup, attribution, governed release, and the closed release.

use super::*;

pub(super) fn accept_report_emission(
    core: &mut SessionCore,
    phase: Phase,
    call: StoredCall,
    task_id: Option<i64>,
    slot_id: Option<i32>,
) -> Result<ActionOutcome, TnLlamaError> {
    let result = (|| {
        let html = if field_use_enabled(core) {
            let response = parse_field_use(&call.arguments, &opened_field_ids(core)?)?;
            let answer = &response["answer"];
            let visible = answer
                .as_str()
                .map_or_else(|| answer.to_string(), str::to_owned);
            check_attributions(core, &crate::report_html::normalized(&visible), &visible)?;
            crate::model_protocol::canonical_text(&response)?
        } else {
            let field = crate::model_protocol::emission_field(
                core.report_contract.separate_governance_message,
            );
            let html = parse_report_content(&call.arguments, field)?;
            validate_html_attributions(core, &html)?;
            html
        };
        let state = &core.governed;
        state.output.emit(
            state.data.as_ref().expect("selected data"),
            &html,
            &core.report_contract.output_event_type,
            core.governed_request(),
            state.view.as_ref().expect("accepted governance"),
            &state.input,
            &state.tools,
        )
    })();
    let publication = match result {
        Ok(output) => output,
        Err(error) => return Err(terminalize(core, error, FailedSink::None)),
    };
    audit_object_register(core, &publication, Some(phase), task_id, slot_id)?;
    let output = publication.object;
    if append_audit(
        core,
        "output_emitted_and_read_back",
        State::GovernedAction,
        State::GovernedAction,
        Some(phase),
        task_id,
        slot_id,
        "allow",
        None,
        AuditFacts::default(),
    )
    .is_err()
    {
        return Err(terminalize(
            core,
            session_error(
                "tn_audit_append_failed",
                "output readback audit append failed",
            ),
            FailedSink::Audit,
        ));
    }
    let source_object_id = core.governed_request().object.id().to_owned();
    push_client_trace(
        core,
        "output_readback",
        State::GovernedAction,
        task_id,
        slot_id,
        Some(output.id().to_owned()),
        Some(call.name),
        Some(output.id().to_owned()),
    );
    if append_audit(
        core,
        "standalone_use_completed",
        State::GovernedAction,
        State::Complete,
        Some(phase),
        task_id,
        slot_id,
        "allow",
        None,
        AuditFacts::default(),
    )
    .is_err()
    {
        return Err(terminalize(
            core,
            session_error(
                "tn_audit_append_failed",
                "standalone completion audit append failed",
            ),
            FailedSink::Audit,
        ));
    }
    // Completion releases the session's admission capacity.
    core.admitted = None;
    push_client_trace(
        core,
        "release",
        State::Complete,
        task_id,
        slot_id,
        Some(output.id().to_owned()),
        None,
        Some(output.id().to_owned()),
    );
    let release = crate::GovernedReportRelease {
        protocol: "tn.llama.release.v2",
        run_id: core.run_id.clone(),
        source_object_id,
        output_object_id: output.id().to_owned(),
        output_object: output.wire().to_owned(),
        tool_objects: core
            .governed
            .tools
            .iter()
            .map(|tool| tool.object.wire().to_owned())
            .collect(),
        trace: core.client_trace.clone(),
    };
    let release_bytes = release
        .to_json_bytes()
        .map_err(|error| terminalize(core, error, FailedSink::None))?;
    if core
        .trace
        .append(SensitiveTraceEvent {
            run_id: &core.run_id,
            phase: Some(phase),
            kind: SensitiveTraceKind::Release,
            task_id,
            slot_id,
            request_json: None,
            rendered_prompt: None,
            runnable_manifest: None,
            raw_model_output: None,
            parsed_content: Some(&release_bytes),
            error_code: None,
        })
        .is_err()
    {
        return Err(terminalize(
            core,
            session_error(
                "tn_sensitive_trace_append_failed",
                "closed native release trace append failed",
            ),
            FailedSink::Trace,
        ));
    }
    consume_outstanding(core);
    core.state = State::Complete;
    Ok(ActionOutcome::GovernedRelease(release))
}
pub(super) fn audit_object_register(
    core: &mut SessionCore,
    publication: &crate::output_tn::GovernedPublication,
    phase: Option<Phase>,
    task_id: Option<i64>,
    slot_id: Option<i32>,
) -> Result<(), TnLlamaError> {
    let failed = publication.register_error.is_some();
    let outcome = if failed {
        "error"
    } else if publication.register_enabled {
        "recorded"
    } else {
        "disabled"
    };
    let mut event = AuditEvent::transition(
        "governed_action",
        "governed_action",
        publication.object.id(),
        outcome,
    );
    event.kind = "object_release_register".into();
    event.request_digest = core.request_digest().into();
    event.llama_task_id = task_id;
    event.llama_slot_id = slot_id;
    event.facts.phase = phase;
    event.error_code = failed.then(|| "tn_object_register_failed".into());
    core.audit.append(event).map(|_| ()).map_err(|_| {
        terminalize(
            core,
            session_error(
                "tn_audit_append_failed",
                "object register outcome audit append failed",
            ),
            FailedSink::Audit,
        )
    })
}
fn parse_report_content(arguments: &str, field: &str) -> Result<String, TnLlamaError> {
    let value =
        crate::strict_json::parse_duplicate_safe_json(arguments.as_bytes()).map_err(|_| {
            session_error(
                "tn_report_proposal_invalid",
                "report proposal is not duplicate-free JSON",
            )
        })?;
    let fields = value
        .as_object()
        .filter(|value| exact_keys(value, &[field]))
        .ok_or_else(|| {
            session_error(
                "tn_report_proposal_invalid",
                "report proposal must contain only the offered result field",
            )
        })?;
    fields[field]
        .as_str()
        .filter(|html| !html.trim().is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            session_error(
                "tn_report_proposal_invalid",
                "report content must be nonempty text",
            )
        })
}

fn parse_field_use(arguments: &str, opened: &BTreeSet<String>) -> Result<Value, TnLlamaError> {
    let invalid = || {
        session_error(
            "tn_field_use_invalid",
            "invalid response under the signed field-use contract",
        )
    };
    let value = crate::strict_json::parse_duplicate_safe_json(arguments.as_bytes())
        .map_err(|_| invalid())?;
    let object = value
        .as_object()
        .filter(|map| exact_keys(map, &["answer", "used_fields"]))
        .ok_or_else(invalid)?;
    let answer = &object["answer"];
    if !(answer.is_number() || answer.as_str().is_some_and(|s| !s.trim().is_empty())) {
        return Err(invalid());
    }
    let mut seen = BTreeSet::new();
    for field in object["used_fields"].as_array().ok_or_else(invalid)? {
        let id = field.as_str().ok_or_else(invalid)?;
        if !opened.contains(id) || !seen.insert(id) {
            return Err(invalid());
        }
    }
    Ok(value)
}

#[cfg(test)]
mod field_use_tests {
    use super::*;

    #[test]
    fn native_field_use_accepts_a_model_authored_subset_and_rejects_invalid_declarations() {
        let opened = BTreeSet::from(["price".into(), "unused".into()]);
        assert!(parse_field_use(r#"{"answer":7,"used_fields":["price"]}"#, &opened).is_ok());
        assert!(
            parse_field_use(r#"{"answer":"public","used_fields":[]}"#, &BTreeSet::new()).is_ok()
        );
        for raw in [
            r#"{"answer":7}"#,
            r#"{"answer":7,"used_fields":["other"]}"#,
            r#"{"answer":7,"used_fields":["price","price"]}"#,
            r#"{"answer":7,"answer":8,"used_fields":[]}"#,
            r#"{"answer":null,"used_fields":[]}"#,
        ] {
            assert!(parse_field_use(raw, &opened).is_err(), "{raw}");
        }
    }
}

pub(super) fn validate_html_attributions(
    core: &SessionCore,
    html: &str,
) -> Result<(), TnLlamaError> {
    // Only the accepted markup reaches the attribution check, so nothing can hide it.
    let visible_text = crate::report_html::visible_report_text(html)?;
    check_attributions(core, &visible_text, html)
}

fn check_attributions(
    core: &SessionCore,
    visible_text: &str,
    content: &str,
) -> Result<(), TnLlamaError> {
    for (section, rule) in &core.report_contract.section_rules {
        let Some(attribution) = &rule.required_attribution else {
            continue;
        };
        let attribution = crate::report_html::normalized(attribution);
        if core.selected_sections.contains(section) {
            if !visible_text.contains(&attribution) {
                return Err(session_error(
                    "tn_required_attribution_missing",
                    "report omitted a selected section's exact human-visible attribution",
                ));
            }
        } else if visible_text.contains(&attribution) || content.contains(attribution.as_str()) {
            return Err(session_error(
                "tn_unselected_attribution_present",
                "report carried attribution for an unselected section",
            ));
        }
    }
    Ok(())
}
