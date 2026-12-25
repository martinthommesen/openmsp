#!/usr/bin/env bash
# Exercise storage and migration tests with separate owner and RLS connections.
set -euo pipefail
cd "$(dirname "$0")/.."

admin_password="$(openssl rand -hex 24)"
export OPENMSP_TEST_PG_APP_PASSWORD
OPENMSP_TEST_PG_APP_PASSWORD="$(openssl rand -hex 24)"
export OPENMSP_TEST_PG_WAL_PASSWORD
OPENMSP_TEST_PG_WAL_PASSWORD="$(openssl rand -hex 24)"

container="$(docker run --rm --detach --publish 127.0.0.1::5432 \
  --env POSTGRES_DB=openmsp --env "POSTGRES_PASSWORD=$admin_password" \
  pgvector/pgvector:pg17 -c wal_level=logical)"
trap 'docker stop --time 3 "$container" >/dev/null' EXIT
endpoint="$(docker port "$container" 5432/tcp)"
export OPENMSP_TEST_PG_ADMIN_DSN="postgres://postgres:$admin_password@$endpoint/openmsp?sslmode=disable"
export OPENMSP_TEST_PG_APP_DSN="postgres://openmsp_app:$OPENMSP_TEST_PG_APP_PASSWORD@$endpoint/openmsp?sslmode=disable"

until docker exec "$container" pg_isready -q -h 127.0.0.1 -U postgres -d openmsp; do
  if (( SECONDS >= 90 )); then
    docker logs --tail 30 "$container"
    exit 1
  fi
  sleep 1
done

# Both packages run migrations on this database. Keep them sequential and
# include the server cases that exercise both memory and PostgreSQL.
for package in ./internal/store/postgres ./internal/server; do
  go test -count=1 -race -timeout 5m "$@" "$package"
done
