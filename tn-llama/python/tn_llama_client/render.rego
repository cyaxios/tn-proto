package tn.llama.client

import rego.v1

default decision := {"allow": false, "reason": "report use or destination refused"}

projection := {
	"messages": "message.content",
	"input": "output_text",
	"prompt": "text",
}

permitted(limit) if limit == null

permitted(limit) if input.destination in limit

decision := {"allow": true, "reason": "admitted report", "actions": actions} if {
	input.operation == "render_text"
	input.writer == input.expected_writer
	input.type == input.expected_type
	input.release.destination == input.destination
	input.release.application == input.use.application
	input.release.purpose == input.use.purpose
	input.release.operation == input.use.operation
	count(input.contracts) > 0
	every contract in input.contracts {
		is_string(contract.policy)
		contract.policy != ""
		is_string(contract.authority)
		contract.authority != ""
		permitted(contract.destinations)
	}
	permitted(input.destinations)
	actions := [
		{"action": "verify_request_digest"},
		{"action": "project", "source": "report_html", "target": projection[input.endpoint]},
	]
}
