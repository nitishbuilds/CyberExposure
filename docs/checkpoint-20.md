# Checkpoint 20: local multi-source ingestion

> Historical checkpoint. Later work follows the [local PostgreSQL architecture](handover/ARCHITECTURE.md).

This checkpoint captures the state of the project after the successful NVD 2026 run. The goal was to prove that real data could be ingested and reconciled on a memory-constrained laptop before adding cloud infrastructure.

## What went wrong and what changed

### CERT-In archive returned HTTP 200 without data

The first listing page returned 20 advisories. The next link returned HTTP 200 but contained only 929 bytes, one anchor and no advisory IDs. The body said "The requested URL is not found." Treating the HTTP status as proof of ingestion success would have hidden the failure.

The diagnostic script checks for expected records and fails when none are found. Session reuse and bounded retries did not resolve the archive problem. Rather than repeatedly requesting the failing page, the historical source was changed to NVD. CERT-In remains a separate India-specific enrichment source. Its historical pagination is still unresolved.

### EPSS metadata did not match the parser

The original parser expected a date such as `2026-12-01`. The downloaded metadata contained `score_date:2026-12-01T12:00:22Z`. The source download succeeded, but parsing failed.

The parser now accepts a date or timezone-aware timestamp, normalizes to a UTC date and validates it against the requested partition. Tests cover the observed metadata format and an incorrect date. The same EPSS partition subsequently loaded 416,103 score rows.

### NVD 2026 exceeded available memory

The first version decompressed and parsed the full JSON document in memory. The NVD 2026 job was killed. Kernel logs confirmed `Out of memory: Killed process 10853 (python)` with `anon-rss:2450988kB`.

The loader was changed to download compressed data to a temporary file, verify the uncompressed size and SHA-256 in chunks, and parse the vulnerability array one record at a time. A generator passes rows to SQLite's `executemany` inside a transaction. Duplicate CVE detection and feed count validation are preserved. A verified cached compressed file can be reused. The implementation still retains a set of seen IDs, so it is not strictly constant-memory.

### Interrupted jobs caused the report itself to fail

An abruptly terminated process left `RUNNING` rows with a NULL detail. The report tried to join these values as strings and raised `TypeError`.

The report now handles NULL values, and an explicit `--recover-interrupted` command marks orphan runs as `INTERRUPTED`. This is operator-driven recovery, not automatic concurrent-job detection. Two interrupted runs were recovered without changing the previously committed source counts. Run recovery only when no other pipeline process is active.

### Why the pipeline continues after individual source failures

The `runs` table tracks each attempted source partition separately. During an initial live run, EPSS failed while NVD, KEV and local CERT-In completed. Successful data was retained. The process returns a nonzero exit status when a requested source fails, rather than masking that failure.

A Git merge conflict in the initial README was also identified during setup. The local documentation and remote LICENSE were chosen for the merge; this checkpoint does not independently verify the earlier remote push.

## Measured results

| Source partition | Loaded rows |
| --- | ---: |
| NVD 2023 | 31,519 |
| NVD 2024 | 39,384 |
| NVD 2025 | 45,727 |
| NVD 2026 | 101,343 |
| EPSS 2026-11-24 | 411,908 |
| EPSS 2026-11-27 | 413,901 |
| EPSS 2026-11-30 | 414,463 |
| EPSS 2026-12-01 | 416,103 |
| KEV current at checkpoint | 1,810 |
| CERT-In local links | 5 |

The reconciliation report showed 217,973 unique NVD CVEs, 1,656,375 EPSS observations, 758 NVD-KEV matches, 212,337 NVD-latest-EPSS matches and five NVD CVEs with CERT-In links. There were 1,052 KEV CVEs outside the loaded NVD scope and no unmatched collected CERT-In CVEs. Source rows are not additive unique vulnerabilities; EPSS contains one observation per CVE and date.

## Memory benchmark

Command:

```bash
/usr/bin/time -v python flagship/pipeline.py --nvd 2026
```

| Metric | Observation |
| --- | ---: |
| Old process anonymous RSS at OOM | 2,450,988 KiB |
| New process maximum total RSS | 51,076 KiB (49.88 MiB) |
| Successfully loaded feed rows | 101,343 |
| Elapsed wall time | 10.07 s |
| Swaps | 0 |
| Exit status | 0 |

The old and new RSS measurements differ, so this is not an exact percentage-reduction benchmark. The successful run reused a verified cached feed and includes metadata retrieval, verification, parsing, SQLite writes and reporting. It does not measure fresh network download throughput. No WSL memory increase was required for the successful run.

## Implementation notes

`flagship/pipeline.py` owns the local multi-source CLI. `JsonStream` decodes individual JSON values; `stream_nvd_rows` validates and yields one CVE at a time. `verify_nvd_file` checks decompressed bytes against publisher metadata. `load_nvd` uses modification-aware upserts and records the source digest in the load manifest after a successful transaction.

`load_kev` replaces the current KEV snapshot in a transaction. `load_epss` validates metadata, CVE identifiers and score ranges, then replaces the requested daily partition. `load_certin` reads the latest local detail files, validates their referenced HTML hash and stores advisory-CVE links. The `risk_signals` SQL view joins NVD to the latest loaded EPSS date, KEV and aggregated CERT-In links without discarding unmatched NVD rows.

`flagship/test_pipeline.py` covers replay, updates, checksums, duplicate rejection, rollback, metadata compatibility, source isolation and recovery. Thirteen unit tests passed locally in 0.834 seconds. Synthetic test fixtures are used only for tests; production loads use public source data.

The main pipeline's SHA-256 at the measured checkpoint is:

```text
a9ff469c3a84b3b8c505218142988016f71471556f0bc8f7a2700dd3358c8635
```

## Next work

Live unchanged-feed replay, watermark and stale-feed checks, historical catch-up after downtime, and wider CERT-In coverage if approved access is available. After the local incremental pipeline is validated, the plan is to integrate S3, Snowflake, dbt and Airflow. There is no claim of organization-specific exposure, commercial savings or completed cloud deployment at this stage.
