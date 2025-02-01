package policies["cia-triad"].integrity

import rego.v1

sensitive_caps := {
	# Broad admin rights; can alter critical system configurations.
	"cap_sys_admin",
	# Can manipulate network settings; affects system integrity.
	"cap_net_admin",
	# Allows debugging; can manipulate process memory.
	"cap_sys_ptrace",
	# Can load/unload kernel modules; risks system integrity.
	"cap_sys_module",
	# Bypasses file permissions; risks unauthorized changes.
	"cap_dac_override",
	# Allows file ownership changes; bypasses restrictions.
	"cap_fowner",
	# Can modify immutable files; affects file integrity.
	"cap_linux_immutable",
	# Can modify MAC policies; undermines mandatory access control.
	"cap_mac_admin",
	# Bypasses MAC restrictions; compromises file/system integrity.
	"cap_mac_override",
	# Can set file capabilities; enables unauthorized operations.
	"cap_setfcap",
	# Can create device nodes; risks injection of rogue devices.
	"cap_mknod",
	# Can modify root filesystem; affects container isolation.
	"cap_sys_chroot",
	# Can change system time; affects timestamps and audit logs.
	"cap_sys_time",
}

sensitive_dirs := {
	# Contains kernel modules; unauthorized changes could compromise system integrity.
	"/lib/modules",
	# Stores device-related information; manipulation can impact hardware-level integrity.
	"/dev",
	# Contains runtime information about processes; tampering could affect container or host process integrity.
	"/proc",
	# Provides access to hardware and system configuration; changes could destabilize the system.
	"/sys",
	# Contains shared libraries; altering files here could compromise application behavior.
	"/lib",
	# Bootloader and kernel configurations;
	# unauthorized modifications could prevent system boot or alter critical behaviors.
	"/boot",
	# Temporary directory for runtime data; misuse could inject malicious files affecting system or container processes.
	"/var/tmp",
	# Contains critical system binaries; modifying files here could disrupt core functionalities.
	"/bin",
	# Contains essential system binaries for admin tasks; tampering impacts system management capabilities.
	"/sbin",
	# Stores logs that may be required for troubleshooting; tampering could hide malicious activity or mislead analysis.
	"/var/log",
	# Contains data for running services; corruption could compromise containerized applications.
	"/var/lib",
	# Root home directory; altering admin files here could bypass or disrupt root-level operations.
	"/root",
	# Hosts configuration files critical for system behavior; tampering affects services and user environments.
	"/etc",
}

# Containers must not mount sensitive host paths.
# Mounting sensitive directories risks tampering with critical files, affecting system integrity.
deny contains msg if {
	some volume in input.request.object.spec.volumes
	some dir in sensitive_dirs
	contains(volume.hostPath.path, dir)
	msg := sprintf(
		"Integrity risk: Container '%v' must not mount integrity sensitive host path '%v'.",
		[input.request.object.spec.containers[0].name, volume.hostPath.path],
	)
}

# Capabilities add
# Adding sensitive capabilities increases the risk of unauthorized changes compromising system integrity.
deny contains msg if {
	some cap in input.request.object.spec.containers[0].securityContext.capabilities.add
	cap in sensitive_caps
	msg := sprintf(
		"Integrity risk: Container '%v' should not add capability '%v'.",
		[input.request.object.spec.containers[0].name, cap],
	)
}

# Read-only root filesystem must be enabled.
# A read-only root filesystem prevents unauthorized modifications to the container's base image.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.readOnlyRootFilesystem == false
	msg := sprintf(
		"Integrity risk: Containers '%v' must have a read-only root filesystem.",
		[input.request.object.spec.containers[0].name],
	)
}

# VolumeMounts read only false
# Writable volume mounts could lead to unauthorized changes to data or configurations.
deny contains msg if {
	some volume_mount in input.request.object.spec.containers[0].volumeMounts
	not volume_mount.readOnly
	msg := sprintf(
		"Integrity risk: Container '%v' must mount volume '%v' as read-only.",
		[input.request.object.spec.containers[0].name, volume_mount.mountPath],
	)
}

# VolumeMounts read only not set
# Volume mounts without explicit read-only settings risk unauthorized data modifications.
deny contains msg if {
	some volume_mount in input.request.object.spec.containers[0].volumeMounts
	volume_mount.readOnly == false
	msg := sprintf(
		"Integrity risk: Container '%v' must mount volume '%v' as read-only.",
		[input.request.object.spec.containers[0].name, volume_mount.mountPath],
	)
}

# Containers must run as non-root users.
# Running as root increases the risk of system-level modifications affecting integrity.
deny contains msg if {
	not input.request.object.spec.containers[0].securityContext.runAsNonRoot
	msg := sprintf(
		"Integrity risk: Container '%v' should run as a non-root user.",
		[input.request.object.spec.containers[0].name],
	)
}

# Running as Non-root user group
# Running as group 0 increases the risk of unauthorized access to sensitive system files.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.runAsGroup == 0
	msg := sprintf(
		"Integrity risk: Container '%v' should not run as group 0.",
		[input.request.object.spec.containers[0].name],
	)
}

# User is not root
# Running as root user increases the risk of unauthorized modifications affecting system integrity.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.runAsUser == 0
	msg := sprintf(
		"Integrity risk: Container '%v' should not run as user 0.",
		[input.request.object.spec.containers[0].name],
	)
}

# supplementalGroups
# Using supplemental group 0 risks unauthorized access to sensitive files or configurations.
deny contains msg if {
	some group in input.request.object.spec.containers[0].securityContext.supplementalGroups
	group == 0
	msg := sprintf(
		"Integrity risk: Container '%v' should not use supplemental group 0.",
		[input.request.object.spec.containers[0].name],
	)
}

# Containers must not have privileged access.
# Privileged containers can access host resources and compromise sensitive data.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.privileged == true
	msg := sprintf(
		"Integrity risk: Container '%v' should not be run as privileged.",
		[input.request.object.spec.containers[0].name],
	)
}
