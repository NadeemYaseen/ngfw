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

## Releases and rollouts (CEN-05)

1. Run `docker compose run --rm central init-release` once. It prints Central's online TUF key.
   The release team builds the root with this key (`gencore-release init --online-key`).
2. Ship the same `1.root.json` in appliance images as `/usr/share/gencore/tuf/root.json`.
3. Publish with `gencore-release publish --central http://127.0.0.1:8080` and an admin token.
   Artefacts land in the `release` volume, so back it up with the database.
4. Start a rollout with `POST /api/v1/rollouts`. Enrolled appliances receive the offer in their
   heartbeat and verify everything against their own root before installing.

## Large fleets: NATS JetStream in front of ClickHouse (CEN-06)

With `CENTRAL_INGEST_NATS_URL` set (for example `nats://nats:4222`, a NATS server with
JetStream run beside Central), the ingest gateway answers devices once JetStream stored their
batch. Central then writes to ClickHouse in larger inserts and rides out a ClickHouse outage
without making devices retry. See ADR-0164 for sizing and limits.
