package tn.polars

default decision := {"allow": false, "reason": "no matching release rule"}

rank := {"public": 0, "internal": 1, "confidential": 2}

clearance := data.tn_polars.policy.audiences[input.audience]

deny contains "policy reference does not match compiled policy" if {
    input.policy_ref != data.tn_polars.policy.policy_ref
}

deny contains "operation is not enabled by this policy artifact" if {
    not input.operation in data.tn_polars.policy.operations
}

deny contains "release audience is not enabled by this policy" if {
    input.operation == "release"
    not data.tn_polars.policy.audiences[input.audience]
}

deny contains reason if {
    input.operation == "release"
    some column in input.columns
    rank[column.classification] > rank[clearance]
    reason := concat("", [input.audience, " release has non-", clearance, " output"])
}

deny contains reason if {
    input.operation == "release"
    some source in input.row_selection_sources
    rank[data.tn_polars.policy.fields[source]] > rank[clearance]
    reason := concat("", [input.audience, " release uses a non-", clearance,
                          " row-selection source"])
}

deny contains reason if {
    input.operation == "release"
    some source in input.row_selection_sources
    not data.tn_polars.policy.fields[source]
    reason := concat("", ["row-selection source ", source,
                          " is not classified by this policy"])
}

deny contains "aggregate support is unknown or missing" if {
    input.operation == "release"
    data.tn_polars.policy.release[input.audience]
    not input.aggregate_support.known == true
}

deny contains "aggregate release is disabled" if {
    input.operation == "release"
    rule := data.tn_polars.policy.release[input.audience]
    input.aggregate_support.aggregated == true
    rule.allow_aggregates == false
}

deny contains "aggregate support facts are incomplete" if {
    input.operation == "release"
    data.tn_polars.policy.release[input.audience]
    not is_boolean(input.aggregate_support.aggregated)
}

deny contains "aggregate support facts are incomplete" if {
    input.operation == "release"
    data.tn_polars.policy.release[input.audience]
    input.aggregate_support.aggregated == true
    not is_array(input.aggregate_support.group_sizes)
}

deny contains "aggregate support facts are incomplete" if {
    input.operation == "release"
    data.tn_polars.policy.release[input.audience]
    input.aggregate_support.aggregated == true
    not is_number(input.aggregate_support.output_rows)
}

deny contains "aggregate support facts are missing for released groups" if {
    input.operation == "release"
    data.tn_polars.policy.release[input.audience]
    input.aggregate_support.aggregated == true
    input.aggregate_support.output_rows > 0
    count(input.aggregate_support.group_sizes) == 0
}

deny contains "aggregate group has too few distinct contributing source rows" if {
    input.operation == "release"
    rule := data.tn_polars.policy.release[input.audience]
    input.aggregate_support.aggregated == true
    some size in input.aggregate_support.group_sizes
    size < rule.min_group_size
}

decision := {"allow": true, "reason": "release satisfies compiled TN policy"} if {
    count(deny) == 0
}

decision := {"allow": false, "reason": concat("; ", deny)} if {
    count(deny) > 0
}
