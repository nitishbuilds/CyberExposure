# Checkpoint 50 — PostgreSQL warehouse

**Proposed commit** `Load SQLite intelligence incrementally into local PostgreSQL`

Added `warehouse/` provision and schema SQL, plus `flagship/warehouse_sync.py` and PostgreSQL integration tests. Used an approved project-local PostgreSQL 16.15 installation from Ubuntu packages, with private Unix-socket access, read-only SQLite extraction, and restricted warehouse and Airflow roles.

The importer streams COPY rows within a warehouse transaction. Unseen NVD partition/digest load keys select changed current records, including late-arriving CVEs. KEV, EPSS and CERT-In compare the active snapshot digest, supporting deletions in a replaced partition and replay of a previously seen snapshot. The operational schema remains independent of SQLite. EPSS version discovery scans SQLite partition keys because the original schema lacks a partition-leading index.

## Evidence

| Run | Result | Elapsed | Timed process peak RSS |
| --- | --- | ---: | ---: |
| `warehouse_sync.py sync` | 2,294,870 rows copied | 34.23 s | 41,604 KiB |
| Unchanged sync | Zero rows copied | 1.07 s | 40,152 KiB |
| `warehouse_sync.py reconcile --record` | Zero differing groups | 2.96 s | 42,600 KiB |

All three fixture integration tests passed. They covered late updates, partition replacement and replay, rejection of concurrent sync, and recovery after a PostgreSQL type error rolled back source changes and downstream watermarks. The first fixture rerun exposed the lifetime of a temporary table under a nested test transaction. Run-specific temporary table names resolved the collision.

The initial sandbox blocked Unix socket binding and access. Approved local execution resolved it while retaining socket-only PostgreSQL configuration. Counts and the original SQLite SHA-256 were independently checked in final validation.
