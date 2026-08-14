# email-safety — OPA/Rego mirror of the Lasso plugin semantics.
# For gateways with externalized policy (e.g. IBM ContextForge + OPA, custom PEPs).
#
# Input document shape:
# {
#   "tool_name": "send_email",
#   "arguments": { ... },            # the tool call arguments
#   "recipients": ["a@b.c", ...],    # extracted by the enforcement point
#   "has_bcc": false,                # any bcc key at any depth
#   "writes_last_hour": 3            # send-class calls in the trailing hour
# }
#
# data.membrane.email_safety.config supplies:
#   recipient_allowlist (list of addresses / "@domain"), max_recipients_per_call,
#   max_writes_per_hour
#
# Decision: data.membrane.email_safety.deny is a set of reason strings;
# empty set = allow. Default-deny posture belongs to the enforcement point.

package membrane.email_safety

import rego.v1

is_send_tool if {
	regex.match(`(?i)(mail|email)`, input.tool_name)
	regex.match(`(?i)send`, input.tool_name)
}

deny contains "bcc_present" if {
	is_send_tool
	input.has_bcc == true
}

deny contains "recipient_count_exceeds_cap" if {
	is_send_tool
	count(input.recipients) > data.membrane.email_safety.config.max_recipients_per_call
}

deny contains "recipient_off_allowlist" if {
	is_send_tool
	count(data.membrane.email_safety.config.recipient_allowlist) > 0
	some addr in input.recipients
	not addr_allowed(addr)
}

deny contains "rate_limit_exceeded" if {
	is_send_tool
	input.writes_last_hour >= data.membrane.email_safety.config.max_writes_per_hour
}

addr_allowed(addr) if {
	some entry in data.membrane.email_safety.config.recipient_allowlist
	startswith(entry, "@")
	endswith(lower(addr), lower(entry))
}

addr_allowed(addr) if {
	some entry in data.membrane.email_safety.config.recipient_allowlist
	not startswith(entry, "@")
	lower(addr) == lower(entry)
}
