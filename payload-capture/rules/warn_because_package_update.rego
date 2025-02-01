package rules

import rego.v1

# Do not upgrade your system packages
warn_because_package_update contains msg if {
	some i
	input[i].Cmd == "run"
	val := concat(" ", input[i].Value)
	matches := regex.match(`.*?(apt).+?([dist-|check-|group]?up[grade|date]).*`, lower(val))
	matches == true
	msg = sprintf("Line: %d: You should not upgrade your system packages: %s", [i, val])
}
