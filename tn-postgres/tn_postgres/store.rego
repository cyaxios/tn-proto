package tn.postgres

import rego.v1

default decision := {"allow": false, "reason": "unauthorized publication"}

decision := {"allow": true, "reason": "sealed publication", "actions": actions} if {
	input.operation == "store_sealed"
	input.application == "postgres"
	input.purpose == input.destination
	input.authority == input.publisher
	input.writer == input.publisher
	input.object_type == "sql.table"
	input.groups == ["input"]
	input.source_id == input.object_id
	input.dataset == input.table
	input.selected_revision == input.revision
	input.terms == input.supported_terms
	actions := [
		{"action": "insert_immutable", "id": input.object_id, "destination": input.destination},
		{"action": "verify_bytes", "id": input.object_id},
	]
}
