# Local setup and operational runbook

## Prepare the environments

Use WSL Ubuntu 24.04 and Python 3.12. Run the commands from the repository root. Keep the existing `.venv` when it is available.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
python3 -m venv data/local/analytics-venv
data/local/analytics-venv/bin/python -m pip install -r requirements-analytics.txt
python3 -m venv data/local/airflow-venv
data/local/airflow-venv/bin/python -m pip install -r requirements-airflow.txt
```

On a new setup, the dependency installs require internet access. Airflow uses the upstream constraint file for its pinned release and Python version. The three environments isolate ingestion, analytics and orchestration dependencies.

## Start PostgreSQL

The default bootstrapping script uses installed binaries from `/usr/lib/postgresql/16/bin`. The tested project-local alternative uses APT and signed Ubuntu repository metadata to download packages into the checkout. It creates a private, separate cluster without installing a system service.

```bash
mkdir -p data/local/postgres-packages data/local/postgres-tools
(
    cd data/local/postgres-packages
    apt-get download postgresql-16 postgresql-client-16 libpq5
)
for package in data/local/postgres-packages/*.deb; do
    dpkg-deb -x "$package" data/local/postgres-tools
done
export CE_PG_BIN="$PWD/data/local/postgres-tools/usr/lib/postgresql/16/bin"
export LD_LIBRARY_PATH="$PWD/data/local/postgres-tools/usr/lib/x86_64-linux-gnu"
export CE_PG_SOCKET="$PWD/data/local/pg-socket"
export CE_PG_PORT=55432
bash warehouse/start_local_postgres.sh
```

The cluster uses a private mode-`0700` socket directory and peer authentication. The mapped OS user can use the four project roles locally. `ce_ingest` owns staging and sync metadata, `ce_dbt` reads staging and owns analytical models, `ce_dashboard` reads the published models and selected operational tables, and `ce_airflow` owns its separate metadata database. This is a single-OS-user development setup. Keeping the services local and the checkout private defines the operating boundary.

To stop the project server cleanly after its clients finish, use `"${CE_PG_BIN:-/usr/lib/postgresql/16/bin}/pg_ctl" -D "$PWD/data/local/postgres-cluster" -m fast -w stop`. Data persists for the next start.

## Prepare source data

Reuse the existing `data/flagship/warehouse.sqlite3`, `data/flagship/raw/`, and `data/raw/certin/` directories when available. For a fresh checkout, see the [original ingestion commands](../flagship/README.md) and collect a small approved real-data scope before running the workflow. Run one ingestion or recovery operation at a time. Reviews of publisher terms and source availability precede external collection.

## Run the offline workflow

```bash
bash orchestration/local_airflow.sh db migrate
bash orchestration/local_airflow.sh dags test cyberexposure_local
```

The manual DAG plans from SQLite, uses already collected sources by default, verifies and records the lake inventory, syncs PostgreSQL, builds and tests dbt, checks warehouse synchronization freshness, and records the grouped reconciliation.

For occasional Airflow UI use, run these commands in separate terminals after migration. The wrapper binds the API to loopback and disables the scheduler's separate network log server. Task logs remain in the local Airflow home. Continuous scheduling is unverified.

```bash
bash orchestration/local_airflow.sh api-server --workers 1
bash orchestration/local_airflow.sh dag-processor
bash orchestration/local_airflow.sh scheduler
```

The workflow can also run without Airflow.

```bash
.venv/bin/python -B flagship/plan_refresh.py
.venv/bin/python -B flagship/lake.py record --summary
data/local/analytics-venv/bin/python -B flagship/warehouse_sync.py sync
export DBT_SEND_ANONYMOUS_USAGE_STATS=false
export DBT_LOG_PATH="$PWD/data/local/dbt-logs"
export DBT_TARGET_PATH="$PWD/data/local/dbt-target"
data/local/analytics-venv/bin/dbt build --project-dir analytics --profiles-dir analytics
data/local/analytics-venv/bin/dbt source freshness --select source:ce_ops.sync_runs --project-dir analytics --profiles-dir analytics
data/local/analytics-venv/bin/python -B flagship/warehouse_sync.py reconcile --record
```

The dbt check reads the last finished PostgreSQL synchronization, including an unchanged replay. A recent sync can be based on older publisher data. The dashboard displays the source-specific dates carried by loaded records, such as an EPSS score date or CERT-In advisory issue date. To assess current publisher freshness, separately check each approved upstream source and compare the appropriate published timestamp or snapshot version.

`CE_APPROVED_LIVE_REFRESH=1` deliberately enables the existing NVD, KEV and EPSS source refresh in the primary checkout for separately authorized operations. CERT-In captures remain a separate collection workflow. One active DAG run and a local live-refresh lock serialize orchestration. Coordinate any direct ingestion commands with Airflow and run reconciliation with acquisition idle. Airflow catch-up is disabled. Its logical execution date cannot reconstruct a historical rolling NVD feed. Backfill explicitly approved annual NVD partitions and EPSS dates using the existing ingestion CLI.

## Open the dashboard

```bash
data/local/analytics-venv/bin/streamlit run flagship/dashboard.py \
  --server.address=127.0.0.1 --server.headless=true --browser.gatherUsageStats=false
```

Open `http://127.0.0.1:8501`. All dashboard queries use the read-only role. Priorities, catalogue searches and history use bounded result sets, with aggregation in PostgreSQL.

## Testing and recovery

- Ingestion and lake tests use standard-library test discovery with the ingestion environment. Fixture mode for PostgreSQL tests requires an empty `cyberexposure_fixture_*` database. Use `"${CE_PG_BIN:-/usr/lib/postgresql/16/bin}/psql" -X -h "${CE_PG_SOCKET:-$PWD/data/local/pg-socket}" -p "${CE_PG_PORT:-55432}" -d postgres -v ON_ERROR_STOP=1 -v warehouse_db=cyberexposure_fixture_tests -f warehouse/bootstrap.sql` as the project cluster administrator. Run `CE_WAREHOUSE_DB=cyberexposure_fixture_tests data/local/analytics-venv/bin/python -B -m unittest discover -s warehouse -p test_sync.py -v`. These tests roll back their PostgreSQL changes.
- Run `data/local/analytics-venv/bin/python -B -m unittest discover -s warehouse -p test_dashboard.py -v` against the real warehouse after a dbt build. It exercises all five pages with Streamlit AppTest.
- For a fixture DAG, create a fresh directory using `.venv/bin/python -B orchestration/fixture.py create data/local/dag-fixture`. Bootstrap a separate database such as `cyberexposure_fixture_dag`. Set `CE_DATA_REPO` to the absolute fixture directory and `CE_WAREHOUSE_DB` to that database when running Airflow. To inject raw-file loss, hold the generated NVD object outside the fixture raw directory, run the DAG, restore that same object, and rerun. `orchestration/fixture.py advance` then adds a synthetic NVD update to verify the incremental model.
- A failed lake check leaves the previous inventory available. Preserve the reported objects and incomplete candidates for inspection. To recover a missing committed object, restore a verified copy under its original path with owner authorization. Verify it with `lake.py inspect --summary` before recording.
- An interrupted SQLite run requires the existing operator recovery command after confirming no ingestion is running. For a PostgreSQL failure, fix the input or connectivity problem and rerun sync. The data write and downstream watermarks commit together.
- PostgreSQL connection failure usually means the project cluster is stopped or the socket/port differs. Start it with the project script, verify the socket settings, and re-run one client. The first dbt validation on the extracted PostgreSQL build exposed a missing optional LLVM library. Bootstrap disables JIT on the project databases for reproducible local execution.
- Raw-file reconciliation detects stored-byte changes, partial writes and missing objects. Routine `reconcile --record` compares and records counts by partition and digest. For a release or an investigation, run the full comparison below with ingestion and sync idle. It streams both databases in key order and compares all replicated fields using their warehouse date and timestamp types. Matching group totals can coexist with missing or extra keys or changed values. The command reports each mismatch category and exits nonzero if it finds drift.

```bash
data/local/analytics-venv/bin/python -B flagship/warehouse_sync.py reconcile --full
```
