# Engineering decisions

| Decision | Why | Constraint |
|---|---|---|
| NVD historical backbone | CERT-In archive pagination returns a soft 404 | Preserve India-specific enrichment, document missing history |
| Bulk gzip feeds rather than thousands of API calls | Efficient historical retrieval | Check official metadata, honor access rules |
| Streaming NVD parser | Confirmed OOM in full-memory loader | Preserve rollback, counts and checksum checks; not constant memory due to ID sets |
| SQLite local foundation | Low cost, existing working transactions and joins | Separate PostgreSQL warehouse later, not a replacement of the local baseline |
| Separate load and run tables | Distinguish data committed from job attempts | No concurrent writers without a design review |
| Timestamp-aware EPSS parsing | Actual metadata changed from date to UTC timestamp | Preserve model and date provenance |
| Incremental refresh with annual fallback | Modified feed has finite coverage | Existing seven-day threshold and 2023+ scope; live catch-up untested |
| Local raw lake next | Reuse existing content-addressed files and improve reconciliation | No cloud costs or unnecessary duplication |
| PostgreSQL, dbt Core, Airflow, Streamlit | Target warehouse, modeling, orchestration and analytics skills | Implement each independently and validate before advancing |
| Human-gated Git checkpoints | Genuine evidence and reversible source changes | Never manufacture commits or claim unfinished work |

Do not alter the selected stack merely for personal preference. If a real blocker requires an alternative, report evidence, alternatives, tradeoffs and obtain approval first.

Owner decision: strict zero additional monetary cost; AWS and Snowflake deployment plans are superseded. GitHub is repository/static documentation hosting, not persistent backend hosting.

## Downstream implementation decisions

| Decision | Reason |
| --- | --- |
| Logical partitions backed by existing file paths | Preserve raw bytes and avoid copying 137.52 MiB into a second lake. |
| Record stored checksums separately from publisher digests | A differently compressed NVD file can yield the same publisher payload digest. |
| Use committed NVD manifest keys and active snapshot digests | Timestamp cutoffs can miss late records, and a previous digest can become the active EPSS or KEV version again. |
| One private PostgreSQL cluster with distinct roles and databases | Keep PostgreSQL and Airflow local, meet privilege boundaries, and limit resource use. |
| Materialize the CVE dimension and keep EPSS as a view | Merge changed NVD rows while avoiding a second materialized copy of more than two million EPSS values. |
| Manual offline DAG for real-data verification | Exercise existing data end to end while respecting the explicit source-acquisition gate. |
| Dashboards expose the underlying evidence fields | Preserve the meaning of confirmed exploitation, missing intelligence, and source coverage. |
