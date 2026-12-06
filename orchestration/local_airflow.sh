#!/usr/bin/env bash
# Execute an Airflow command with the project-local PostgreSQL metadata database.
set -euo pipefail
repo=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
export CE_PG_SOCKET="${CE_PG_SOCKET:-$repo/data/local/pg-socket}"
export CE_PG_PORT="${CE_PG_PORT:-55432}"
export AIRFLOW_HOME="${CE_AIRFLOW_HOME:-$repo/data/local/airflow}"
export AIRFLOW__CORE__DAGS_FOLDER="$repo/orchestration/dags"
export AIRFLOW__CORE__LOAD_EXAMPLES=False
export AIRFLOW__CORE__EXECUTOR=LocalExecutor
export AIRFLOW__CORE__PARALLELISM=2
export AIRFLOW__API__HOST=127.0.0.1
export AIRFLOW__USAGE_DATA_COLLECTION__ENABLED=False
export AIRFLOW__DATABASE__SQL_ALCHEMY_CONN
AIRFLOW__DATABASE__SQL_ALCHEMY_CONN=$(python3 -c '
import os
from urllib.parse import urlencode
settings = urlencode({"host": os.environ["CE_PG_SOCKET"], "port": os.environ["CE_PG_PORT"]})
print("postgresql+psycopg2://ce_airflow@/airflow_metadata?" + settings)
')
export DBT_SEND_ANONYMOUS_USAGE_STATS=false
export DBT_LOG_PATH="${DBT_LOG_PATH:-$repo/data/local/dbt-logs}"
export DBT_TARGET_PATH="${DBT_TARGET_PATH:-$repo/data/local/dbt-target}"
export PYTHONDONTWRITEBYTECODE=1
if [[ "${1:-}" == scheduler ]]; then
    shift
    set -- scheduler --skip-serve-logs "$@"
fi
exec "${CE_AIRFLOW_BIN:-$repo/data/local/airflow-venv/bin/airflow}" "$@"
