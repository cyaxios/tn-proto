package tn.settlement

import rego.v1

default decision := {"allow": false, "reason": "unapproved settlement operation"}

# A change to any term requires a new review of the SQLite grants.
settlement if {
	input.policy == "agents.md#finance.sale@1#sha256:730be9cebb54cc9a406d924268239ae1ed43363d5ef870d04c6e517d3d2ae33c"
	input.application == "settlement"
	input.purpose == "settle"
	input.destination == "sqlite:local-settlement/effects"
}

decision := {"allow": true, "reason": "sale lookup"} if {
	settlement
	input.operation == "lookup"
	input.columns == {"sale_id": "sale_id"}
}

decision := {"allow": true, "reason": "credit", "actions": [{"action": "verify_stored_fields"}]} if {
	settlement
	input.operation == "insert"
	input.columns == {"sale_id": "sale_id", "amount": "credited"}
}
