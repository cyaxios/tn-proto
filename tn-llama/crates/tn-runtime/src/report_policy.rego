package tn.llama

import rego.v1

default decision := {"allow": false, "reason": "report route or selection refused"}

permits(limit) if limit == null

permits(limit) if input.destination in limit

on_route if {
	input.use == data.profile.use
	input.destination in data.profile.destinations
	count(input.limits) > 0
	every limit in input.limits {
		permits(limit)
	}
}

decision := {"allow": true, "reason": "present verified governance"} if {
	on_route
	input.stage == "admit"
	input.groups == []
}

valid_selection if count(input.groups) > 0

valid_selection if input.field_use == true

selected if {
	on_route
	input.stage == "open"
	is_array(input.groups)
	valid_selection
	every group in input.groups {
		data.profile.sections[group].propagate
	}
}

tools := [{"action": "execute_tool", "group": group, "name": name} |
	some group in input.groups
	name := data.profile.sections[group].tool
	name != null
]

credits := [{"action": "require_attribution", "group": group, "text": text} |
	some group in input.groups
	text := data.profile.sections[group].attribution
	text != null
]

decision := {"allow": true, "reason": "open governed sections", "actions": actions} if {
	selected
	actions := array.concat([{"action": "propagate_governance"}], array.concat(tools, credits))
}
