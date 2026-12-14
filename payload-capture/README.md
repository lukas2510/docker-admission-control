# Payload capture

Before writing policies, the thesis recorded what ctrdac actually sends to an admission controller.
This folder holds the tools and the results of that step.

```text
webhook/          a Flask webhook that logs every AdmissionReview and allows it, and a script that decodes the container spec
docker-compose/   test containers, from insecure (captest) to hardened (secure-compose)
images/           a minimal image that runs as a non-root user
manifests/        `docker inspect` output of hello-world, for comparison
payloads/         the captured AdmissionReview requests, one folder per test container
```

ctrdac sends a container in one of two forms:

- `k8s.json`: by default, translated into a Kubernetes Pod, which the policies in [`../policies`](../policies) evaluate.
- `payload.json` or `*nok8s*.json`: with `-no-k8s-conversion`, the raw OCI runtime specification, base64-encoded.
  `decoded.json` is that specification decoded by [`webhook/container-spec-decode.py`](webhook/container-spec-decode.py).

Comparing the two forms of the same container shows which settings get lost in translation; this is the starting point of the translation analysis in the thesis.

## Capturing payloads

The webhook needs TLS, because ctrdac calls it over HTTPS.
In a throwaway VM, from `webhook/`:

```sh
# A self-signed certificate for the VM's IP address (set it in openssl.cnf; 10.0.2.15 is the VirtualBox default)
openssl genpkey -algorithm RSA -out privkey.pem
openssl req -new -x509 -key privkey.pem -out cert.pem -config openssl.cnf
sudo cp cert.pem /usr/local/share/ca-certificates/ctrdac-webhook.crt
sudo update-ca-certificates

# Stop Docker, which also stops its containerd, and start containerd on its own
sudo systemctl stop docker
sudo containerd --config /etc/containerd/config.toml --log-level info &

# The webhook, ctrdac pointing at it, and dockerd behind ctrdac
python3 webhook.py &
sudo ../../ctrdac -proxy-listener-socket /tmp/ctrdac.sock -validating-webhook https://10.0.2.15:8443/webhook -containerd-socket /var/run/containerd/containerd.sock &
sudo dockerd --containerd /tmp/ctrdac.sock &
```

Every container started now is written to `webhook/payload.json`; add `-no-k8s-conversion` to the ctrdac command to capture the raw form.
