package policies["cia-triad"].confidentiality

import rego.v1

sensitive_caps := {
	# Broad access to system admin operations; can access host resources.
	"cap_sys_admin",
	# Can manipulate network configuration; risks data interception.
	"cap_net_admin",
	# Allows process debugging; exposes sensitive memory content.
	"cap_sys_ptrace",
	# Enables raw socket usage; risks data sniffing/spoofing.
	"cap_net_raw",
	# Can modify file ownership; bypasses confidentiality protections.
	"cap_fsetid",
	# Can terminate any process; disrupts secure operations.
	"cap_kill",
	# Can create device nodes; risks access to host devices.
	"cap_mknod",
	# Allows changing group IDs; risks privilege escalation.
	"cap_setgid",
	# Allows changing user IDs; risks unauthorized access.
	"cap_setuid",
	# Can set file capabilities; allows unauthorized operations.
	"cap_setfcap",
	# Can modify process capabilities; bypasses privilege restrictions.
	"cap_setpcap",
	# Can change root directory; risks access to sensitive paths.
	"cap_sys_chroot",
	# Can load kernel modules; compromises host integrity.
	"cap_sys_module",
	# Allows raw device access; risks unauthorized data access.
	"cap_sys_rawio",
}

sensitive_dirs := {
	# Contains critical configuration files (e.g. user credentials, system settings);
	# unauthorized access risks sensitive data exposure.
	"/etc",
	# Stores application and service data (e.g., databases); could expose sensitive information about applications.
	"/var/lib",
	# Contains system and application logs; could reveal sensitive operational details or credentials.
	"/var/log",
	# Stores user home directories; contains user-specific sensitive files, including personal data and configuration.
	"/home",
	# Contains the home directory of the root user; often includes highly sensitive administrative files.
	"/root",
	# Contains bootloader and kernel configurations; compromise could lead to system tampering or unauthorized access.
	"/boot",
	# Provides information about running processes and kernel; can expose sensitive runtime details.
	"/proc",
	# Provides access to system and hardware information; could leak details about hardware or device configurations.
	"/sys",
	# Temporary file storage; attackers could place or access sensitive files if not properly isolated.
	"/tmp",
	# Contains device files; unauthorized access can lead to misuse of system devices or sensitive data leaks.
	"/dev",
}

# Containers must not have privileged access.
# Privileged containers can access host resources and compromise sensitive data.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.privileged == true
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not be run as privileged.",
		[input.request.object.spec.containers[0].name],
	)
}

# Containers must run as non-root users.
# Running as root increases the risk of unauthorized access to sensitive data.
deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.runAsNonRoot
	msg := sprintf(
		"Confidentiality risk: Container '%v' should run as a non-root user.",
		[input.request.object.spec.containers[0].name],
	)
}

# Containers must not mount sensitive host paths.
# Mounting sensitive directories could expose host-level sensitive data to the container.
deny contains msg if {
	some volume in input.request.object.spec.volumes
	some dir in sensitive_dirs
	contains(volume.hostPath.path, dir)
	msg := sprintf(
		"Confidentiality risk: Container '%v' must not mount sensitive host path '%v'.",
		[input.request.object.spec.containers[0].name, volume.hostPath.path],
	)
}

# Capabilities add
# Adding sensitive capabilities increases the risk of exposing or tampering with sensitive data.
deny contains msg if {
	some cap in input.request.object.spec.containers[0].securityContext.capabilities.add
	cap in sensitive_caps
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not add capability '%v'.",
		[input.request.object.spec.containers[0].name, cap],
	)
}

# Running as Non-root user group
# Running as group 0 increases the risk of unauthorized access to sensitive data.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.runAsGroup == 0
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not run as group 0.",
		[input.request.object.spec.containers[0].name],
	)
}

# User is not root
# Running as root user exposes sensitive data to unauthorized access.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.runAsUser == 0
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not run as user 0.",
		[input.request.object.spec.containers[0].name],
	)
}

# supplementalGroups
# Using supplemental group 0 risks exposing sensitive files to unauthorized access.
deny contains msg if {
	some group in input.request.object.spec.containers[0].securityContext.supplementalGroups
	group == 0
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not use supplemental group 0.",
		[input.request.object.spec.containers[0].name],
	)
}

# HostPorts
# Exposing host ports risks unintentional data exposure or interception of sensitive information.
deny contains msg if {
	some port in input.request.object.spec.containers[0].ports
	port.hostPort
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not use hostPorts.",
		[input.request.object.spec.containers[0].name],
	)
}
