package tn.catalog

import rego.v1

default decision := {"allow": false, "reason": "unapproved catalog access"}

metadata := {"dataset_edition": "tn.dataset.edition", "policy_revision": "tn.policy.revision"}

decision := {"allow": true, "reason": "inspect signed metadata", "actions": actions} if {
	input.operation == "inspect_metadata"
	input.writer == input.authority
	input.object_id == input.expected_id
	input.object_type == metadata[input.group]
	actions := [{"action": "open_group", "group": input.group}]
}

decision := {"allow": true, "reason": "resolve sealed source", "actions": actions} if {
	input.operation == "resolve_source"
	input.writer == input.authority
	input.dataset == input.scope
	input.source_id == input.selected_source_id
	input.revision == input.selected_revision
	input.use in input.eligible_uses
	count(input.groups) > 0
	actions := [{"action": "verify_source", "id": input.source_id, "groups": input.groups}]
}
