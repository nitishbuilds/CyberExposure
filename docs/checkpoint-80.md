# Checkpoint 80 — Airflow orchestration

**Proposed commit** `Orchestrate offline CyberExposure runs with local Airflow`

Added the `orchestration/` DAG and wrapper, a synthetic fixture helper, and `flagship/plan_refresh.py`. The DAG runs refresh planning, the authorized source step, lake validation, warehouse synchronization, dbt build, freshness, and reconciliation in order. A single active run, single active task, bounded retries, subprocess timeouts, and a live-refresh lock protect the local workflow. The default offline mode uses existing source data. Airflow 3.4.0 keeps metadata in `airflow_metadata` under its separate restricted PostgreSQL role.

## Evidence

- `bash orchestration/local_airflow.sh db migrate` initialized the separate metadata database.
- `bash orchestration/local_airflow.sh dags test cyberexposure_local` completed the seven tasks on the existing data. Airflow recorded a 32.39 s run. The timed wrapper finished in 44.65 s with 247,048 KiB peak RSS. The repeat warehouse sync copied zero rows, dbt passed 44 nodes, and all source counts reconciled.
- An isolated fixture with a held NVD file failed at the lake gate after the configured retry. Restoring the fixture file produced a successful run in 14.14 s of Airflow-recorded duration. A subsequent fixture update ran successfully in 12.85 s and propagated one changed CVE to dbt.

The initial real-data DAG surfaced a wrapper error treating the refresh planner's ISO timestamp string as a datetime. Serializing the planner's returned value directly fixed the failure. Airflow service scheduling and live source collection were outside the offline verification. Historical backfills must use explicitly chosen source partitions.
