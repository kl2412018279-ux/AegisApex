#!/usr/bin/env bash
# Builds a scratch database for the e2e tests from the same Supabase shim and
# migrations as supabase/tests/run.sh. Uses the standard PG* variables.
#   PGHOST=localhost PGUSER=postgres api/test/setup-db.sh
set -euo pipefail
cd "$(dirname "$0")/../../supabase"
DB=${E2E_DB:-aegis_api_e2e}
psql -q -c "drop database if exists $DB" -c "create database $DB" postgres
for f in tests/supabase_shim.sql migrations/*.sql; do
  PGOPTIONS='-c client_min_messages=warning' psql -q -v ON_ERROR_STOP=1 -d "$DB" -f "$f"
done
echo "Database $DB ready"
