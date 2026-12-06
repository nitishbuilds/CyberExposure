# Milestones and quality gates

The percentages track portfolio implementation milestones. The owner authorized continuous work on the existing feature branch, with internal verification at each checkpoint. External acquisition, new infrastructure permissions and Git publication remain explicit owner decisions.

| Gate | Deliverable and evidence |
| --- | --- |
| 40% | Reused raw objects, source partitions, stored checksums and an atomic inventory. [Evidence](../checkpoint-40.md) |
| 50% | Private PostgreSQL warehouse, streaming replication, atomic updates and source reconciliation. [Evidence](../checkpoint-50.md) |
| 60% | Dimensional grains, scoped evidence semantics and cross-source models. [Evidence](../checkpoint-60.md) |
| 70% | Local dbt builds, incremental merge, integrity tests and freshness. [Evidence](../checkpoint-70.md) |
| 80% | A separate Airflow metadata database, offline real-data run, and fixture failure and recovery. [Evidence](../checkpoint-80.md) |
| 90% | Warehouse-backed Streamlit dashboard and UI tests. [Evidence](../checkpoint-90.md) |
| 100% | End-to-end local validation, measurements, runbook and source-only study archive. [Evidence](../checkpoint-100.md) |
