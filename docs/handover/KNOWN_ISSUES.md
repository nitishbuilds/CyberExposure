# Known issues and limits

- CERT-In historical pagination returned a soft 404. The verified snapshot contains five links from one advisory. Collection and redistribution follow the source terms.
- Loaded NVD scope follows the chosen partitions. The verified warehouse contains 1,045 KEV entries outside that NVD scope. EPSS covers five selected dates. The default refresh plans dates after the latest observed one, leaving earlier gaps for explicit backfill.
- Full live prolonged-downtime catch-up remains unverified. The existing planner uses the last successful or skipped check, an annual scope beginning in 2023, and a bounded EPSS batch.
- The SQLite ingestion jobs remain single-writer operations. Coordinate direct invocations with Airflow and run SQLite interruption recovery only after active jobs exit.
- Routine warehouse reconciliation compares counts by partition and digest. The release check also compares every synchronized key and payload field. Each check detects drift for investigation. Manually editing the source tables or resetting or switching SQLite lineage falls outside the incremental synchronization contract.
- Dashboard source dates describe loaded records. dbt freshness measures the last PostgreSQL synchronization. Publisher freshness requires a separate live check.
- The stack runs locally. GitHub hosts repository code and documentation, with optional static Pages. Live publisher refresh, continuous Airflow scheduling and external publication remain unverified.
