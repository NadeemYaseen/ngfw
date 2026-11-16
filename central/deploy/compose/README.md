# Gencore Central on a single VM

```sh
cd central/deploy/compose
pw=$(openssl rand -hex 24)
printf '%s' "$pw" > pg-password
printf 'postgres://central:%s@postgres:5432/central?sslmode=disable' "$pw" > db-url
chmod 644 pg-password db-url   # read by the containers' non-root users
chmod 700 .                    # keep the directory itself private to the operator
docker compose up -d --build
docker compose exec central gencore-central create-token --name admin --role admin
curl -H "Authorization: Bearer gct_…" http://127.0.0.1:8080/api/v1/devices
```

Central listens on loopback only. Put a TLS reverse proxy in front of it, or mount a
certificate and set `GENCORE_CENTRAL_TLS_CERT` and `GENCORE_CENTRAL_TLS_KEY`. The
`pg-password` and `db-url` files are secrets; they are git-ignored.
