# Gencore Central on a single VM

```sh
cd central/deploy/compose
pw=$(openssl rand -hex 24)
printf '%s' "$pw" > pg-password
printf 'postgres://central:%s@postgres:5432/central?sslmode=disable' "$pw" > db-url
openssl rand -hex 32 > secrets-key           # seals TOTP secrets; back it up with the CA volume
chmod 644 pg-password db-url secrets-key     # read by the containers' non-root users
chmod 700 .                    # keep the directory itself private to the operator
docker compose build
docker compose run --rm central init-ca      # prints the CA fingerprint; run once
CENTRAL_HOSTNAMES=central.example.com docker compose up -d
printf '%s\n' 'a long admin passphrase' | docker compose exec -T central gencore-central create-user --name admin --role admin
docker compose exec central gencore-central create-token --name automation --role operator
curl -H "Authorization: Bearer gct_…" http://127.0.0.1:8080/api/v1/devices
```

The operator API listens on loopback only. The device listener (`:8443`, mutual TLS with
certificates from the device CA) is published so appliances can enrol and connect; the CA lives
in the `ca` volume, so back it up. Put a TLS reverse proxy in front of it, or mount a
certificate and set `GENCORE_CENTRAL_TLS_CERT` and `GENCORE_CENTRAL_TLS_KEY`. The
`pg-password`, `db-url` and `secrets-key` files are secrets; they are git-ignored.
