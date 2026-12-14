# Runtime Admission Control for Docker Containers

![Open Policy Agent](https://img.shields.io/badge/policy--as--code-Open%20Policy%20Agent%20%C2%B7%20Rego-7D9199?logo=openpolicyagent&logoColor=white)
![Docker and containerd](https://img.shields.io/badge/runtime-Docker%20%C2%B7%20containerd-2496ED?logo=docker&logoColor=white)
![Bachelor's thesis](https://img.shields.io/badge/thesis-TUM%20%C3%97%20Siemens-3070B3)

Kubernetes checks every workload against security policies before it starts, through admission control.
Plain Docker, as it runs on industrial edge devices, has no such gate: any container that `docker compose up` asks for gets created, privileged or not.

This project closes that gap and measures how well the fix works.
It puts [`ctrdac`](https://github.com/google/ctrdac), an open-source proxy by Google, between `dockerd` and `containerd`.
ctrdac turns every container creation into a Kubernetes `AdmissionReview` and asks the [Open Policy Agent](https://www.openpolicyagent.org/) (OPA) whether to allow it.
The policies are written as code in Rego and cover the CIA triad (confidentiality, integrity, availability) and the Kubernetes Pod Security Standards (baseline and restricted).

**The headline result:** of 39 insecure container configurations, the setup blocks every one whose settings ctrdac translates to Kubernetes (20 of 20).
The other 19 depend on settings ctrdac does not translate, and 12 of them get through.
A field-by-field analysis explains why: 81.8% of the security-relevant fields of the container specification have no translation in ctrdac yet, and translations for 15.4% of all security-relevant fields would be easy to add.

📄 **[Bachelor's thesis (PDF, 64 pages)](thesis/build/main.pdf)**, with the full approach, evaluation and the translation analysis.

![Architecture: docker compose calls dockerd, ctrdac intercepts the create call and asks OPA, and only an allowed request reaches containerd](assets/infrastructure.png)

## What this project shows

- **Container security.**
  39 insecure container configurations, built into variants of a real industrial edge application and each mapped to the risk it creates: privileged mode, dangerous Linux capabilities, root user or group, sensitive host mounts, a writable root filesystem, host ports, missing resource limits and health checks, and missing seccomp, AppArmor or SELinux profiles.
- **Policy as code.**
  44 deny rules in Rego, grouped into five policy sets that can be enforced on their own or together.
- **Docker internals.**
  How `dockerd`, `containerd` and the OCI runtime specification fit together, and where a proxy can intercept container creation without changing Docker.
- **Kubernetes admission control outside Kubernetes.**
  The same `AdmissionReview` protocol and the same Pod Security Standards, applied to plain Docker hosts.
- **A measurable evaluation.**
  Every test case is classified by whether ctrdac translates the relevant field and whether OPA catches the risk, and every security-relevant field of the OCI specification is rated for translation status, risk and implementation effort.
- **Infrastructure as code.**
  The test environment was provisioned with Terraform on AWS EC2 (Debian 12) and configured with Ansible, as described in Chapter 5 of the thesis.
  Those playbooks are not part of this repository.
- **The industrial context.**
  The test application is the Siemens Industrial Edge example app: Node-RED, a Mosquitto MQTT broker, InfluxDB and a Python analytics service, each in its own container.

## Results

| Policy set | Test cases | Field translated by ctrdac | Blocked correctly | Flagged only because the field was missing | Missed |
|---|---:|---:|---:|---:|---:|
| Confidentiality | 8 | 6 | 6 | 0 | 2 |
| Integrity | 9 | 6 | 6 | 0 | 3 |
| Availability | 8 | 2 | 2 | 5 | 1 |
| Pod Security baseline | 8 | 2 | 2 | 0 | 6 |
| Pod Security restricted | 6 | 4 | 4 | 2 | 0 |
| **Total** | **39** | **20** | **20** | **7** | **12** |

Where ctrdac translates a field, detection is 100%.
Where it does not, the policy either sees nothing (12 cases) or fires only because a field is absent, not because of its value (7 cases): a correct verdict for the wrong reason.
The fix is therefore in ctrdac's translation, not in the policies, and the thesis lists which missing fields to add first.

## A policy

Each rule inspects the Pod that ctrdac builds from the container and explains its verdict.
From [`policies/cia-triad/confidentiality/confidentiality.rego`](policies/cia-triad/confidentiality/confidentiality.rego):

```rego
deny contains msg if {
	input.request.object.spec.containers[0].securityContext.privileged == true
	msg := sprintf(
		"Confidentiality risk: Container '%v' should not be run as privileged.",
		[input.request.object.spec.containers[0].name],
	)
}
```

[`policies/system/main.rego`](policies/system/main.rego) collects the deny messages of the enforced policy sets and answers ctrdac with an `AdmissionReview` response.
By default it enforces the confidentiality set; to enforce more, union their deny sets there, for example `confidentiality.deny | baseline.deny`.

## Try the policies in seconds

No VM is needed to see the policies decide.
[`payload-capture/payloads/`](payload-capture/payloads/) holds real `AdmissionReview` requests that ctrdac sent during the thesis, and OPA can evaluate them directly:

```sh
docker run --rm -v "$PWD:/repo:ro" -w /repo openpolicyagent/opa:0.70.0 \
  eval -f raw -d policies -i payload-capture/payloads/privileged/k8s.json 'data.system.main.response'
```

The privileged container is refused with six reasons, among them `should not be run as privileged` and `should not add capability 'cap_sys_admin'`.
The same command on `payload-capture/payloads/user-1337/k8s.json` allows the container.

## Run the full setup

The setup replaces the Docker daemon of the machine it runs on, and the cleanup script deletes every container, image and volume.
Use a throwaway VM; the thesis used Debian 12.

Requirements: Docker Engine with containerd, [OPA](https://www.openpolicyagent.org/docs/latest/#running-opa) on the `PATH`, and Go 1.21 or newer to build ctrdac.

```sh
# 1. Build ctrdac from the upstream repository and put the binary in the repository root
git clone https://github.com/google/ctrdac /tmp/ctrdac-src
(cd /tmp/ctrdac-src && go build -o ctrdac .)
cp /tmp/ctrdac-src/ctrdac .

# 2. Start containerd, OPA with the policies, ctrdac, and dockerd behind ctrdac (logs go to logs/)
sudo ./setup_ctrdac_opa.sh

# 3. Start a test application: example-app is the secure reference, the other folders carry the risks
cd edge-apps/confidentiality-risk && sudo ./start_app.sh

# 4. Remove everything Docker created
sudo ../container_cleanup.sh
```

A refused container fails at `docker compose up`, and `logs/opa.log` and `logs/ctrdac.log` show each decision.

## Repository structure

```text
policies/              Rego policies: CIA triad, Pod Security baseline and restricted, and the main decision
edge-apps/             the Industrial Edge example app and one variant per risk category
setup_ctrdac_opa.sh    wires containerd, OPA, ctrdac and dockerd together
payload-capture/       a logging webhook, test containers and the AdmissionReview payloads ctrdac sent
thesis/                LaTeX sources of the thesis and the built PDF
assets/                the architecture figure
```

## About

Bachelor's thesis *Admission Control for Industrial Edge* by Lukas Häußler, at the Chair of Software & Systems Engineering of the Technical University of Munich (Prof. Dr. Alexander Pretschner), in collaboration with Siemens AG, supervised by Dr. Patrick Stöckle, submitted in February 2025.

ctrdac is developed by Google under the Apache 2.0 licence and is not included here; it is built from its [upstream repository](https://github.com/google/ctrdac).
