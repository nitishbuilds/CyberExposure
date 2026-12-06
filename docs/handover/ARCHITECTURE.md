# Architecture

## Local data flow

```text
NVD annual/modified gzip JSON + publisher metadata
CISA KEV catalogue JSON
FIRST EPSS dated gzip CSV                     CERT-In listing and details
            |                                                |
            +---------------- Python ingestion --------------+
                               |
                     content-addressed raw objects
                               |
         lake inventory     SQLite committed source tables
             |                      |
             |             read-only incremental export
             |                      |
         validation      PostgreSQL ce_stage and ce_ops
             |                      |
             +------ Airflow        +--- dbt ce_analytics --- Streamlit
                     |
              PostgreSQL airflow_metadata
```

## Responsibilities

- `src/` holds bounded CERT-In retrieval and validation. Future captures share content-addressed HTML objects and retain timestamped metadata. The pipeline reads existing details locally.
- `flagship/pipeline.py` and `refresh.py` retain the SQLite schema, manifests, source semantics and refresh planning. `plan_refresh.py` exposes the plan from a read-only connection.
- `flagship/lake.py` verifies disk objects and reconciles `loads` and CERT-In capture metadata. It publishes the derived inventory only after validation, retaining stored hash expectations across runs.
- `flagship/warehouse_sync.py` streams a consistent SQLite read snapshot through PostgreSQL COPY. NVD consumes unseen partition/digest manifest keys, while KEV, EPSS and CERT-In compare active digests. Changes and watermark updates share a PostgreSQL transaction.
- `analytics/` organizes dbt sources, staging views, intermediate joins and marts. Only the CVE dimension is materialized incrementally. The EPSS fact view reuses the warehouse source data.
- `orchestration/` executes one local DAG run at a time with a dedicated PostgreSQL metadata database and role. `flagship/dashboard.py` queries the analytical models and limited operational metrics using a read-only role.

## Operating boundaries

The dedicated PostgreSQL cluster listens only on a mode-`0700` Unix socket and uses local peer authentication. Streamlit and optional Airflow UI bind to loopback. Actual source acquisition is separately authorized. The tested end-to-end run uses the existing public-source data previously ingested to SQLite. GitHub hosts code and documentation. The [runbook](../runbook.md) lists the local installation and recovery steps.
