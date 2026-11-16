# Gencore Central on a single VM

```sh
cd central/deploy/compose
pw=$(openssl rand -hex 24)
printf '%s' "$pw" > pg-password
printf 'postgres://central:%s@postgres:5432/central?sslmode=disable' "$pw" > db-url
chmod 644 pg-password db-url   # read by the containers' non-root users
chmod 700 .                    # keep the directory itself private to the operator
docker compose build
docker compose run --rm central init-ca      # prints the CA fingerprint; run once
CENTRAL_HOSTNAMES=central.example.com docker compose up -d
docker compose exec central gencore-central create-token --name admin --role admin
curl -H "Authorization: Bearer gct_…" http://127.0.0.1:8080/api/v1/devices
```

The operator API listens on loopback only. The device listener (`:8443`, mutual TLS with
certificates from the device CA) is published so appliances can enrol and connect; the CA lives
in the `ca` volume, so back it up. Put a TLS reverse proxy in front of it, or mount a
certificate and set `GENCORE_CENTRAL_TLS_CERT` and `GENCORE_CENTRAL_TLS_KEY`. The
`pg-password` and `db-url` files are secrets; they are git-ignored.
