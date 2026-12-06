#!/usr/bin/env bash
# Start a project-owned PostgreSQL cluster with socket-only access.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
local_dir="$repo/data/local"
cluster="$local_dir/postgres-cluster"
socket="$local_dir/pg-socket"
port="${CE_PG_PORT:-55432}"
bin="${CE_PG_BIN:-/usr/lib/postgresql/16/bin}"
admin=$(id -un)
mkdir -p "$local_dir"
if [[ ! -e "$socket" ]]; then
    mkdir -m 700 "$socket"
fi
if [[ $(stat -c '%u:%a' "$socket") != "$(id -u):700" ]]; then
    printf '%s\n' 'Expected a private project socket directory owned by the current user.' >&2
    exit 1
fi
if [[ ! -f "$cluster/PG_VERSION" ]]; then
    "$bin/initdb" -D "$cluster" --auth-local=peer --auth-host=scram-sha-256 --no-instructions
fi
if [[ ! "$admin" =~ ^[a-z_][a-z_0-9-]*$ ]]; then
    printf '%s\n' 'Configure the peer mapping manually for this OS user.' >&2
    exit 1
fi
if [[ ! -f "$local_dir/pg_hba.conf" ]]; then
    umask 077
    printf 'local all %s peer\nlocal all all peer map=cyberexposure\n' "$admin" > "$local_dir/pg_hba.conf"
    for role in ce_ingest ce_dbt ce_dashboard ce_airflow; do
        printf 'cyberexposure %s %s\n' "$admin" "$role"
    done > "$local_dir/pg_ident.conf"
fi
if ! "$bin/pg_ctl" status -D "$cluster" > /dev/null 2>&1; then
    options="-c listen_addresses='' -c unix_socket_directories='$socket' -c unix_socket_permissions=0700"
    options="$options -c port=$port -c hba_file='$local_dir/pg_hba.conf' -c ident_file='$local_dir/pg_ident.conf'"
    options="$options -c max_connections=24 -c shared_buffers=64MB -c work_mem=8MB"
    "$bin/pg_ctl" -D "$cluster" -l "$local_dir/postgres.log" -o "$options" -w start
fi
"$bin/psql" -X -h "$socket" -p "$port" -U "$admin" -d postgres -v ON_ERROR_STOP=1 -f "$repo/warehouse/bootstrap.sql"
