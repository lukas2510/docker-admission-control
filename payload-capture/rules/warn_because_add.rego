package rules

import rego.v1

# Do not use ADD if possible
deny_because_add_used contains msg if {
	some i
	input[i].Cmd == "add"
	msg = sprintf("Line %d: Consider using COPY instead of ADD", [i])
}
