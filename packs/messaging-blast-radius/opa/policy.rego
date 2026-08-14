# messaging-blast-radius — OPA/Rego mirror of the Lasso plugin semantics.
#
# Input document shape:
# {
#   "tool_name": "send_sms",
#   "destinations": ["+15551234567", ...],  # extracted by the enforcement point
#   "writes_last_hour": 2
# }
#
# data.membrane.messaging_blast_radius.config supplies:
#   destination_allowlist (exact numbers or "prefix*"), max_destinations_per_call,
#   max_writes_per_hour

package membrane.messaging_blast_radius

import rego.v1

is_message_tool if {
	regex.match(`(?i)(sms|message|text)`, input.tool_name)
	regex.match(`(?i)(send|create)`, input.tool_name)
}

deny contains "destination_count_exceeds_cap" if {
	is_message_tool
	count(input.destinations) > data.membrane.messaging_blast_radius.config.max_destinations_per_call
}

deny contains "destination_off_allowlist" if {
	is_message_tool
	count(data.membrane.messaging_blast_radius.config.destination_allowlist) > 0
	some dest in input.destinations
	not dest_allowed(dest)
}

deny contains "rate_limit_exceeded" if {
	is_message_tool
	input.writes_last_hour >= data.membrane.messaging_blast_radius.config.max_writes_per_hour
}

dest_allowed(dest) if {
	some entry in data.membrane.messaging_blast_radius.config.destination_allowlist
	endswith(entry, "*")
	startswith(dest, trim_suffix(entry, "*"))
}

dest_allowed(dest) if {
	some entry in data.membrane.messaging_blast_radius.config.destination_allowlist
	not endswith(entry, "*")
	dest == entry
}
