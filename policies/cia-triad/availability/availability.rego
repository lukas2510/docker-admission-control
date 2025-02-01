package policies["cia-triad"].availability

import rego.v1

sensitive_caps := {
	# Broad admin rights; can disrupt system operations.
	"cap_sys_admin",
	# Can reconfigure networks; risks availability of services.
	"cap_net_admin",
	# Enables raw socket usage; risks DoS attacks.
	"cap_net_raw",
	# Can modify resource limits; risks resource exhaustion.
	"cap_sys_resource",
	# Can terminate processes; disrupts critical services.
	"cap_kill",
	# Can reboot the system; risks service availability.
	"cap_sys_boot",
	# Can load/unload kernel modules; risks stability of the system.
	"cap_sys_module",
	# Can modify system time; disrupts time-sensitive processes.
	"cap_sys_time",
	# Can change process priorities; risks starvation of critical tasks.
	"cap_sys_nice",
	# Can lock shared memory; risks resource denial.
	"cap_ipc_lock",
	# Can prevent system suspend; risks energy/resource waste.
	"cap_block_suspend",
}

# Ensure resource limits are defined.
# Lack of resource limits risks resource exhaustion, impacting system availability.
deny contains msg if {
	not input.request.object.spec.containers[0].resources.limits.cpu
	not input.request.object.spec.containers[0].resources.limits.memory
	msg := sprintf(
		"Availability risk: Container '%v' must define resource limits for CPU and memory.",
		[input.request.object.spec.containers[0].name],
	)
}

# Ensure resource requests are defined.
# Lack of resource requests risks scheduling failures, impacting availability.
deny contains msg if {
	not input.request.object.spec.containers[0].resources.requests.cpu
	not input.request.object.spec.containers[0].resources.requests.memory
	msg := sprintf(
		"Availability risk: Container '%v' must define resource requests for CPU and memory.",
		[input.request.object.spec.containers[0].name],
	)
}

# Liveness probes must be configured.
# Liveness probes ensure container health and recovery during failures.
deny contains msg if {
	not input.request.object.spec.containers[0].livenessProbe
	msg := sprintf(
		"Availability risk: Container '%v' must define a liveness probe to ensure self-healing.",
		[input.request.object.spec.containers[0].name],
	)
}

# Readiness probes must be configured.
# Readiness probes ensure the container is ready to serve traffic.
deny contains msg if {
	not input.request.object.spec.containers[0].readinessProbe
	msg := sprintf(
		"Availability risk: Container '%v' must define a readiness probe to ensure traffic routing only when ready.",
		[input.request.object.spec.containers[0].name],
	)
}

# Containers must not add sensitive capabilities.
# Adding certain capabilities can disrupt service availability.
deny contains msg if {
	some cap in input.request.object.spec.containers[0].securityContext.capabilities.add
	cap in sensitive_caps
	msg := sprintf(
		"Availability risk: Container '%v' must not add capability '%v'.",
		[input.request.object.spec.containers[0].name, cap],
	)
}

# Containers must not run in privileged mode.
# Privileged mode can destabilize the system, impacting availability.
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.privileged == true
	msg := sprintf(
		"Availability risk: Container '%v' must not run in privileged mode.",
		[input.request.object.spec.containers[0].name],
	)
}

# Containers must not use hostPort.
# Using hostPort can lead to conflicts and service unavailability.
deny contains msg if {
	some port in input.request.object.spec.containers[0].ports
	port.hostPort
	msg := sprintf(
		"Availability risk: Container '%v' must not use hostPort '%v'.",
		[input.request.object.spec.containers[0].name, port.hostPort],
	)
}

# Containers must explicitly define ports.
# Undefined ports can lead to communication issues and affect service availability.
deny contains msg if {
	not input.request.object.spec.containers[0].ports
	msg := sprintf(
		"Availability risk: Container '%v' must explicitly define ports for communication.",
		[input.request.object.spec.containers[0].name],
	)
}
