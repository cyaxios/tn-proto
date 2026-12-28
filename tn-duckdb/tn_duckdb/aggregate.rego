package tn.duckdb

import rego.v1

default decision := {"allow": false, "reason": "unsupported DuckDB report"}

terms := {
	"use_for": "Calculate the declared metric for the named purpose.",
	"do_not_use_for": "Raw row disclosure or unlisted operations.",
	"consequences": "Count rows with non-null amounts. Apply the audience minimum to each group.\nReject null group keys and null or duplicate join keys on either side.\nInclude source credits and round half to even at the specified decimal scale.",
	"on_violation_or_error": "Withhold the report.",
}

permitted if input.destinations == null

permitted if input.destination in input.destinations

report if {
	input.application == "duckdb"
	input.operation == "compute"
	input.purpose == input.rule.purpose
	input.authority != ""
	input.policy != ""
	is_string(input.revision)
	input.revision == input.selected_revision
	input.terms == terms
	input.dataset == input.rule.table
	input.metric == input.rule.metric
	input.columns == sort(object.keys(input.rule.types))
	permitted
}

key_checks := [] if input.metric.key == null

key_checks := [{"action": "unique_non_null", "field": input.metric.key}] if input.metric.key != null

group_checks := [] if input.destination == "internal"

group_checks := [{"action": "minimum_count", "rows": n}] if {
	input.destination == "public"
	n := input.rule.public_minimum
	is_number(n)
	n >= 2
}

decision := {"allow": true, "reason": "signed aggregate", "actions": actions} if {
	report
	checks := array.concat(key_checks, group_checks)
	actions := array.concat(checks, [
		{"action": "round_half_even", "decimals": input.rule.decimals},
		{"action": "credit", "source": input.rule.credit},
	])
}
