package policies["podsecurity-baseline"]

import rego.v1

allowed_capabilities := [
	"CAP_AUDIT_WRITE", "CAP_CHOWN", "CAP_DAC_OVERRIDE", "CAP_FOWNER",
	"CAP_FSETID", "CAP_KILL", "CAP_MKNOD", "CAP_NET_BIND_SERVICE",
	"CAP_SETFCAP", "CAP_SETGID", "CAP_SETPCAP", "CAP_SETUID", "CAP_SYS_CHROOT",
]

allowed_se_linux_options_type := ["", "container_t", "container_init_t", "container_kvm_t", "container_engine_t"]

allowed_profiles := ["RuntimeDefault", "Localhost"]

# Undefined is allowed for all rules

# Privileged containers
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.privileged == true
	msg := sprintf(
		"Baseline Risk: Container '%v' should not be run as privileged",
		[input.request.object.spec.containers[0].name],
	)
}

# Capabilities
# docker has a default set of capabilities that are allowed:
# https://github.com/moby/moby/blob/master/oci/caps/defaults.go#L6-L19,
# these don't show up in securityContext.capabilities.add when ctrdac sends the AdmissionReview
deny contains msg if {
	some cap in input.request.object.spec.containers[0].securityContext.capabilities.add
	not cap in allowed_capabilities
	msg := sprintf(
		"Baseline Risk: Container '%v' should not add capability: '%v'",
		[input.request.object.spec.containers[0].name, cap],
	)
}

# HostPorts
deny contains msg if {
	input.request.object.spec.containers[0].ports.hostPort != 0
	msg := sprintf(
		"Baseline Risk: Container '%v' should not use hostPort: '%v'",
		[input.request.object.spec.containers[0].name, input.request.object.spec.containers[0].ports.hostPort],
	)
}

# AppArmor
deny contains msg if {
	some type in input.request.object.spec.containers[0].securityContext.appArmorProfile.type
	not type in allowed_profiles
	msg := sprintf(
		"Baseline Risk: Container '%v' should use AppArmor profile 'runtime/default'",
		[input.request.object.spec.containers[0].name],
	)
}

# SELinux type
deny contains msg if {
	some option in input.request.object.spec.containers[0].securityContext.seLinuxOptions.type
	not option in allowed_se_linux_options_type
	msg := sprintf(
		"Baseline Risk: Container '%v' uses not allowed SELinux option type: '%v'",
		[input.request.object.spec.containers[0].name, option],
	)
}

# SELinux user
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.seLinuxOptions.user != ""
	msg := sprintf(
		"Baseline Risk: Container '%v' uses not allowed SELinux user'",
		[input.request.object.spec.containers[0].name],
	)
}

# /proc Mount Type
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.procMount != "Default"
	msg := sprintf(
		"Baseline Risk: Container '%v' should use procMount 'Default'",
		[input.request.object.spec.containers[0].name],
	)
}

# Seccomp
deny contains msg if {
	some profile in input.request.object.spec.containers[0].securityContext.seccompProfile.type
	not profile in allowed_profiles
	msg := sprintf(
		"Baseline Risk: Container '%v' should use not use Seccomp profile type '%v'",
		[input.request.object.spec.containers[0].name, profile],
	)
}
