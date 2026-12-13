#!/usr/bin/env bash
# Start the Postgres container, load Pagila, apply roles. Idempotent.
set -euo pipefail
cd "$(dirname "$0")"

CONTAINER="scoped-pg-mcp-db"
PORT="55432"
# postgres:17, pinned so that results record one known version (17.12).
IMAGE="postgres@sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9"
SUPER_DSN="postgresql://postgres:postgres@127.0.0.1:${PORT}/pagila"

bash fetch_pagila.sh

if docker ps -a --format '{{.Names}}' | grep -qx "$CONTAINER"; then
  docker start "$CONTAINER" >/dev/null
else
  # Autovacuum runs at unpredictable times and changes cost estimates, so it is off.
  docker run -d --name "$CONTAINER" \
    -e POSTGRES_PASSWORD=postgres \
    -p "127.0.0.1:${PORT}:5432" \
    "$IMAGE" -c autovacuum=off >/dev/null
fi

echo "waiting for postgres on 127.0.0.1:${PORT}"
# Check over TCP: the image's temporary init server listens on the socket only.
for i in $(seq 1 60); do
  if docker exec "$CONTAINER" pg_isready -h 127.0.0.1 -U postgres -q; then
    break
  fi
  sleep 1
done
docker exec "$CONTAINER" pg_isready -h 127.0.0.1 -U postgres -q || {
  echo "ERROR: postgres did not become ready" >&2
  exit 1
}

# Create the pagila database if missing.
if ! docker exec "$CONTAINER" psql -U postgres -tAc \
    "SELECT 1 FROM pg_database WHERE datname = 'pagila'" | grep -q 1; then
  docker exec "$CONTAINER" psql -U postgres -qc "CREATE DATABASE pagila"
fi

# Load pagila only once (idempotent: keyed on the film table existing).
if ! docker exec "$CONTAINER" psql -U postgres -d pagila -tAc \
    "SELECT 1 FROM information_schema.tables WHERE table_name = 'film'" | grep -q 1; then
  echo "loading pagila schema and data"
  docker exec -i "$CONTAINER" psql -U postgres -d pagila -v ON_ERROR_STOP=1 -q \
    -f /dev/stdin < pagila-schema.sql
  docker exec -i "$CONTAINER" psql -U postgres -d pagila -v ON_ERROR_STOP=1 -q \
    -f /dev/stdin < pagila-data.sql
  # Collect statistics once, so that plan costs are the same on every machine.
  # The lists restore the state that the committed estimates were measured in.
  PAYMENTS="$(printf 'payment_p2022_%02d, ' $(seq 1 7))"
  docker exec "$CONTAINER" psql -U postgres -d pagila -v ON_ERROR_STOP=1 -q \
    -c "ANALYZE ${PAYMENTS} actor, address, city, country, customer, film, film_actor, film_category, inventory, rental, staff, store" \
    -c "VACUUM ${PAYMENTS} film_actor, film_category, inventory, rental"
fi

echo "applying roles"
docker exec -i "$CONTAINER" psql -U postgres -d pagila -v ON_ERROR_STOP=1 -q \
  -f /dev/stdin < roles.sql

echo "db up: ${SUPER_DSN}"
