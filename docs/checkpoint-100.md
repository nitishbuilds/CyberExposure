# Checkpoint 100 — End-to-end validation and handoff

**Proposed commit** `Document verified local workflow and release evidence`

CyberExposure completed its local development roadmap on the existing feature branch. The verified path starts with already collected real public-source data and ends with a PostgreSQL-backed dashboard. The work used local processing, zero paid services, and a separate synthetic fixture for recovery and changed-record tests.

Nitish established the project scope, executed the original ingestion checkpoint, and approved the downstream architecture and local infrastructure. Codex implemented and exercised the downstream workflow with that approval.

## Final reconciliation

| Source | SQLite | PostgreSQL | Differing partition/digest groups |
| --- | ---: | ---: | ---: |
| NVD | 219,888 | 219,888 | 0 |
| KEV | 1,810 | 1,810 | 0 |
| EPSS | 2,073,167 | 2,073,167 | 0 |
| CERT-In | 5 | 5 | 0 |
| Total | 2,294,870 | 2,294,870 | 0 |

The real-data lake contains 19 files and 144,197,457 physical bytes, with one group of three identical legacy advisory HTML files. The existing SQLite database remained 398,970,880 bytes with SHA-256 `4beb08ab1c781f10db43732df4e747e1099503d88361c7f1472e487a3d4c4e6d` before and after downstream validation.

The release check `warehouse_sync.py reconcile --full` streamed all 2,294,870 records from each database. It found zero missing keys, unexpected keys, or changed payload rows. It took 20.39 s at 45,520 KiB peak process RSS. A fixture confirmed that the full check catches substituted keys and field changes even when grouped counts match. A dbt test independently compares each materialized CVE record with its warehouse stage.

## Acceptance evidence

| Check | Observed result |
| --- | --- |
| Original ingestion and refresh suite | 19 passed before implementation |
| Ingestion plus lake suite | 25 passed after implementation. The normal `--report` CLI also passed against an isolated fixture database. |
| Warehouse integration | 5 passed. Coverage includes rollback, replay, late arrivals, independent date/advisory replacements, equal-count drift detection and concurrency rejection. |
| dbt Core and dbt-postgres | 13 models and 32 data tests passed. PostgreSQL synchronization freshness passed. |
| Airflow offline | Seven tasks succeeded on existing data. The final reviewed run took 26.35 s as recorded by Airflow. A fixture failed at the raw-file gate, recovered, and successfully propagated one later NVD update. |
| Streamlit | All five pages and the KEV filter passed AppTest against actual PostgreSQL. Windows Chrome verified the Priorities and Pipeline health pages and captured both. |
| Access boundary | PostgreSQL used a private `0700` Unix socket. The dashboard role could read its mart and lacked insert, staging and Airflow metadata access. Active Airflow API and Streamlit TCP listeners were on loopback. |

The initial warehouse COPY took 34.23 s at 41,604 KiB timed-process RSS. An unchanged replay took 1.07 s at 40,152 KiB. Reconciliation took 2.96 s at 42,600 KiB, and raw lake verification took 7.09 s at 23,140 KiB. The final 25-test regression took 1.51 s at 36,044 KiB. Each figure measures a separate command in this workspace. Total combined service memory was outside the measurement.

## Final publication review

- The dashboard separates the loaded upstream record dates from PostgreSQL sync completion in UTC. The screenshots show EPSS on December 2 and a PostgreSQL sync on December 6. The dbt check uses only `ce_ops.sync_runs.finished_at`. Current publisher freshness requires a separate upstream check. The browser review also found that whole percentages rounded scores such as `0.99999` to `100%`. The tables now display probabilities to five decimal places.
- Process trees were sampled once per second in WSL. With PostgreSQL, the Airflow API, DAG processor, idle scheduler and a browser-rendered Streamlit app running together, peak combined proportional set size (PSS) was **827,287 KiB** (808 MiB) across 14 samples. Minimum WSL available memory was **1,349,592 KiB** (1.29 GiB). With the long-running Airflow services stopped and the manual DAG running alongside warm Streamlit and PostgreSQL, the measured peak was **618,823 KiB** (604 MiB) across 40 samples. WSL saw 3,677,864 KiB of RAM. These short samples exclude the Windows browser's memory and do not establish a whole-laptop or long-running workload ceiling.
- Starting the scheduler exposed Airflow's automatic worker log listener on a wildcard address. The local wrapper now passes `--skip-serve-logs`. During the corrected concurrent check, the Streamlit and Airflow API listeners were both loopback-only and port 8793 was absent.
- Re-extracted the approved Ubuntu PostgreSQL packages into a scratch directory and confirmed that both `postgres` and `psql` reported 16.15. Dependency checks passed in the existing analytics and Airflow environments. The runbook now uses the full project-local `psql` path, shows the Airflow service commands, and includes the release-grade reconciliation command.
- Reviewed the study archive member list and checked candidate text for credential patterns. Confirmed ignore coverage for local databases, raw data, environments, generated artifacts, logs and private configuration. Both reviewed browser captures are available in [the dashboard section](../README.md#dashboard).

## Reproduction and publication

Follow the [runbook](runbook.md) and [data dictionary](data-dictionary.md). Review the [implementation file list](implementation-files.md) and the checkpoint records before staging. Stage only reviewed source and documentation paths on `feature/local-data-lake`, review the staged diff, and publish after the owner approves. Keep the owner’s existing tags and use the approved final review to decide whether to publish a new release tag.

A practical Git sequence is a lake commit, a warehouse-and-models commit, an orchestration-and-dashboard commit, and a documentation/evidence commit. The milestone documents supply proposed messages. This records the actual implementation progression without backdating work or tagging unverified intermediate states.

Live publisher refresh, continuous production scheduling and cloud deployment remain unverified. Airflow service startup was checked during the memory sample, and the workflows with recorded outcomes were manual offline runs. Historical source coverage limitations are in [Known issues](handover/KNOWN_ISSUES.md). The source-only study archive contains implementation materials and sanitized evidence while datasets, databases, secrets, environments, logs and Git internals remain local.
