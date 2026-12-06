# Implementation file list

Changes are on `feature/local-data-lake` from `2e5e357`. The owner handover files began as untracked.

## Modified tracked files

- `.env.example`
- `.gitignore`
- `README.md`
- `docs/checkpoint-20.md`
- `docs/checkpoint-30.md`
- `flagship/README.md`
- `flagship/pipeline.py`
- `src/certin_common.py`
- `src/ingest_certin.py`
- `src/verify_certin.py`

## Owner handover files

- `AGENTS.md`
- `docs/handover/0-to-30-study-guide.md`
- `docs/handover/ARCHITECTURE.md`
- `docs/handover/DECISIONS.md`
- `docs/handover/FIRST_TASK.md`
- `docs/handover/KNOWN_ISSUES.md`
- `docs/handover/PROJECT_CONTEXT.md`
- `docs/handover/ROADMAP.md`

## New implementation and documentation files

- `analytics/dbt_project.yml`
- `analytics/models/intermediate/int_certin_coverage.sql`
- `analytics/models/intermediate/int_latest_epss.sql`
- `analytics/models/marts/bridge_certin_cve.sql`
- `analytics/models/marts/dim_certin_advisory.sql`
- `analytics/models/marts/dim_cve.sql`
- `analytics/models/marts/dim_date.sql`
- `analytics/models/marts/fact_epss_daily.sql`
- `analytics/models/marts/kev_intelligence.sql`
- `analytics/models/marts/models.yml`
- `analytics/models/marts/vulnerability_intelligence.sql`
- `analytics/models/staging/sources.yml`
- `analytics/models/staging/stg_certin.sql`
- `analytics/models/staging/stg_epss.sql`
- `analytics/models/staging/stg_kev.sql`
- `analytics/models/staging/stg_nvd.sql`
- `analytics/profiles.yml`
- `analytics/tests/bridge_certin_grain.sql`
- `analytics/tests/dim_cve_matches_staging.sql`
- `analytics/tests/fact_epss_integrity.sql`
- `analytics/tests/source_to_mart_counts.sql`
- `docs/DEVELOPMENT_STATUS.md`
- `docs/checkpoint-100.md`
- `docs/checkpoint-40.md`
- `docs/checkpoint-50.md`
- `docs/checkpoint-60.md`
- `docs/checkpoint-70.md`
- `docs/checkpoint-80.md`
- `docs/checkpoint-90.md`
- `docs/data-dictionary.md`
- `docs/implementation-files.md`
- `docs/runbook.md`
- `docs/screenshots/01-vulnerability-priorities.png`
- `docs/screenshots/02-pipeline-health.png`
- `flagship/dashboard.py`
- `flagship/lake.py`
- `flagship/plan_refresh.py`
- `flagship/test_lake.py`
- `flagship/warehouse_sync.py`
- `orchestration/dags/cyberexposure_local.py`
- `orchestration/fixture.py`
- `orchestration/local_airflow.sh`
- `requirements-airflow.txt`
- `requirements-analytics.txt`
- `warehouse/bootstrap.sql`
- `warehouse/schema.sql`
- `warehouse/start_local_postgres.sh`
- `warehouse/test_dashboard.py`
- `warehouse/test_sync.py`

The owner's two experimental scripts remain local and are outside the publication file list.
Ignored local artifacts include the lake inventory, PostgreSQL cluster, isolated environments, tool logs, and study archive.
