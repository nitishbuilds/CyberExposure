# Local ingestion pipeline

Run these commands from the repository root using the project virtual environment.

```bash
python -m unittest discover -s flagship -p 'test_*.py' -v
python flagship/pipeline.py --nvd 2023 2024 2025 2026 --kev
python flagship/pipeline.py --epss 2026-11-24 2026-11-27 2026-11-30 2026-12-01
python flagship/pipeline.py --certin
python flagship/pipeline.py --report
```

The historical NVD and EPSS partitions above were successfully processed during checkpoint 20. Source content may change. The CERT-In command reads existing local detail snapshots and does not fetch the website. Run it only after local snapshots are available. Keep sufficient free disk space for compressed files and the SQLite database.

## Storage

The database is `data/flagship/warehouse.sqlite3`. NVD, KEV and EPSS files are stored by digest under `data/flagship/raw/`. CERT-In files are under `data/raw/certin/`. Audit both roots with `python flagship/lake.py inspect --summary`.

| Table or view | Grain and purpose |
| --- | --- |
| nvd | One row per CVE; severity and timestamps |
| kev | One row per CVE in the current KEV catalogue |
| epss | One row per CVE and score date |
| certin | One row per advisory-CVE pair |
| loads | Successful source/partition/digest manifests |
| runs | One row per attempted source partition |
| risk_signals | Joined severity and exploitation signals |

NVD content is verified against official SHA-256 and size metadata. Digests for other sources record file integrity and are not independent publisher authentication. Writes to the database use transactions; CERT-In currently commits per advisory.

## Recovery and maintenance

Only when no ingestion process is active:

```bash
python flagship/pipeline.py --recover-interrupted --report
```

To try the rolling NVD modified feed:

```bash
python flagship/pipeline.py --nvd modified
```

An unchanged NVD digest can be skipped based on its successful load manifest. The modified feed is a limited rolling window, not a complete catch-up mechanism. Checkpoint 30 verified live replay and added the refresh planner with annual fallback. Live prolonged-downtime catch-up remains unverified. Do not repeatedly retry access-denied or rate-limited requests.

`analysis.sql` contains queries for review buckets, Indian advisory matches, EPSS score changes within the same model and run history. Review buckets are illustrative signals. They are not an official risk model or asset-specific remediation advice.

See [checkpoint 20](../docs/checkpoint-20.md) for observed counts, tests, benchmark scope and known limitations.

See the [local workflow runbook](../docs/runbook.md) for PostgreSQL, dbt, Airflow and Streamlit.
