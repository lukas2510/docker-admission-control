### ctrdac setup with webhook

Stop docker (that kills containerd with the same shot):

```
systemctl stop docker
```

Restart containerd yourself:

```
containerd --config /etc/containerd/config.toml --log-level info
```
Create certificate:

```
nano openssl.cnf with content 

[ req ]
default_bits = 2048
default_keyfile = privkey.pem
distinguished_name = req_distinguished_name
x509_extensions = v3_ca
prompt = no

[ req_distinguished_name ]
C = US
ST = State
L = City
O = MyOrg
OU = MyOrgUnit
CN = 10.0.2.15  # IP-Adresse als CN

[ v3_ca ]
subjectAltName = @alt_names

[ alt_names ]
IP.1 = 10.0.2.15  # IP-Adresse im SAN
DNS.1 = localhost  # optional, falls du auch DNS-Namen verwenden willst

openssl genpkey -algorithm RSA -out privkey.pem

openssl req -new -x509 -key privkey.pem -out cert.pem -config openssl.cnf

```

Add certificate to trusted ones:

```
sudo cp cert.pem /usr/local/share/ca-certificates/ctrdac-webhook.crt

sudo update-ca-certificates
```


Start `webhook`:

```
python3 webhook.py
```

Start `ctrdac`:

```
./ctrdac -proxy-listener-socket /tmp/ctrdac.sock -validating-webhook https://10.0.2.15:8443/webhook -containerd-socket /var/run/containerd/containerd.sock
```

And restart dockerd pointing to `ctrdac`:

```
dockerd --containerd /tmp/ctrdac.sock
```