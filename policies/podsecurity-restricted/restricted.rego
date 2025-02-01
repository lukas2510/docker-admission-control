package policies["podsecurity-restricted"]

import data.policies["podsecurity-baseline"] as baseline
import rego.v1

allowed_seccomp_profiles := ["RuntimeDefault", "Localhost"]

# If you drop: -ALL, ctrdac translates it to the following capabilities to be dropped:
capabilties_drop_all := [
	"cap_chown",
	"cap_dac_override",
	"cap_fowner",
	"cap_fsetid",
	"cap_kill",
	"cap_setgid",
	"cap_setuid",
	"cap_setpcap",
	"cap_net_raw",
	"cap_sys_chroot",
	"cap_mknod",
	"cap_audit_write",
	"cap_setfcap",
]

# Restricted Pod Security Policy extends baseline
deny contains msg if {
	some msg in baseline.deny
}

# Privilege Escalation
deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.allowPrivilegeEscalation
	msg := sprintf(
		"Restricted Risk: Container '%v' must explicitly set allowPrivilegeEscalation to false",
		[input.request.object.spec.containers[0].name],
	)
}

# Running as Non-root
deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.runAsNonRoot
	msg := sprintf(
		"Restricted Risk: Container '%v' should run as non-root user",
		[input.request.object.spec.containers[0].name],
	)
}

# Running as Non-root user
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.runAsUser == 0
	msg := sprintf(
		"Restricted Risk: Container '%v' should not run as user 0",
		[input.request.object.spec.containers[0].name],
	)
}

# Seccomp
deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.seccompProfile
	msg := sprintf(
		"Restricted Risk: Container '%v' should use Seccomp profile",
		[input.request.object.spec.containers[0].name],
	)
}

deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.seccompProfile.type
	msg := sprintf(
		"Restricted Risk: Container '%v' should use Seccomp profile type",
		[input.request.object.spec.containers[0].name],
	)
}

deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.seccompProfile.type in allowed_seccomp_profiles
	allowed_profiles_str := concat(" or ", allowed_seccomp_profiles)
	msg := sprintf(
		"Restricted Risk: Container '%v' should use Seccomp profile type '%v'",
		[input.request.object.spec.containers[0].name, allowed_profiles_str],
	)
}

# Capabilities add
deny contains msg if {
	some cap in input.request.object.spec.containers[0].securityContext.capabilities.add
	cap != "NET_BIND_SERVICE"
	msg := sprintf(
		"Restricted Risk: Container '%v' should not add capability '%v'",
		[input.request.object.spec.containers[0].name, cap],
	)
}

# Capabilities drop
deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.capabilities.drop
	msg := sprintf(
		"Restricted Risk: Container '%v' should drop all capabilities.",
		[input.request.object.spec.containers[0].name],
	)
}

# Capabilities drop
deny contains msg if {
	some cap in capabilties_drop_all
	not cap in input.request.object.spec.containers[0].securityContext.capabilities.drop
	msg := sprintf(
		"Restricted Risk: Container '%v' should drop all capabilities. Capability '%v' is not dropped",
		[input.request.object.spec.containers[0].name, cap],
	)
}
