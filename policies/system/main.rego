package system

import rego.v1

import data.policies["cia-triad"].availability
import data.policies["cia-triad"].confidentiality
import data.policies["cia-triad"].integrity
import data.policies["podsecurity-baseline"] as baseline
import data.policies["podsecurity-restricted"] as restricted

main := {
	"apiVersion": "admission.k8s.io/v1",
	"kind": "AdmissionReview",
	"response": response,
}

default uid := ""

uid := input.request.uid

response := {
	"allowed": false,
	"uid": uid,
	"status": {"message": reason},
} if {
	# put all the denys of the security levels you want to enforce
	# for this you have to union the deny sets with the union operator "|"
	# e.g. confidentiality, baseline = concat(", ", confidentiality.deny | baseline.deny)
	reason := concat(", ", confidentiality.deny)
	reason != ""
} else := {
	"allowed": true,
	"uid": input.request.uid,
}

# use this if you want to enforce no security level
response_privileged := {
	"allowed": true,
	"uid": uid.input.request.uid,
}
