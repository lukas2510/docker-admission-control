package rules

import rego.v1

give_commands(input_line) := commands if {
	parts := regex.split(`(&&)|(\|\|)|(\|)|;|(\$\()`, input_line)
	commands := [new_part | some part in parts; new_part := trim(part, " \t")]
}

give_command_parts(command_line) := regex.split(`\s+`, command_line)


warn_go_build contains msg if {
	some i,input_part in input
	input_part.Cmd == "run"
	commands := give_commands(input_part.Value[0])
	some c_cmd in commands
	c_parts := give_command_parts(c_cmd)

	c_parts[0] == "go"
	c_parts[1] == "build"
    # Check if the command is in the last stage
    count([j|
        some j, other_part in input
        j > i
        other_part.Cmd == "from"
    ]) == 0

	msg := "Go build in the last stage of a Dockerfile is not recommended"
}