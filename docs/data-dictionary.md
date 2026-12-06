# CyberExposure data dictionary

SQLite remains the operational source of truth. PostgreSQL stores its committed state in `ce_stage`, records synchronization in `ce_ops`, and serves dbt models in `ce_analytics`.

## Operational and warehouse tables

| Source | Grain and key | Fields and semantics |
| --- | --- | --- |
| `nvd` | One CVE, keyed by `cve` | Publication and modification timestamps, NVD status, nullable CVSS score/version/source/type, feed payload digest. PostgreSQL timestamps are UTC-aware. |
| `kev` | One present catalogue CVE, keyed by `cve` | Vendor, product, CISA addition and due dates, stated ransomware-use status, stored JSON digest. A replacement may remove rows. |
| `epss` | One CVE × score date, keyed by `(cve, score_date)` | Probability and percentile in [0, 1], model version, stored gzip digest. A score date is a publication date. |
| `certin` | One advisory × CVE, keyed by `(advisory, cve)` | Nullable issue date/severity, source URL, raw HTML digest. An advisory replacement may remove links. |
| SQLite `loads` | Source × logical partition × digest | Source URL, load time and feed rows processed. NVD processed rows can overlap across loads. |
| SQLite `runs` | One attempted source partition, keyed by run ID | Start and finish, status and optional detail. |
| `ce_ops.nvd_loads` | NVD partition × digest | Which committed NVD loads the warehouse has applied, with the SQLite load time. |
| `ce_ops.snapshot_state` | Source × active partition | Digest currently replicated for KEV, EPSS, or CERT-In. |
| `ce_ops.sync_runs` | One committed warehouse sync ID | Start, finish, rows copied, changed partitions per source. Stage `sync_id` points to the run that copied the row. |
| `ce_ops.reconciliation` | Check timestamp × source | SQLite count, warehouse count and number of differing partition/digest groups. |

## Analytical models

| Model | Grain | Relationship or interpretation |
| --- | --- | --- |
| `dim_cve` | One loaded NVD CVE | Current CVSS and timestamps. Loads incrementally by synchronization ID and merges on CVE. |
| `dim_date` | One calendar date | Inclusive warehouse date bounds. ISO year/week and month attributes. |
| `dim_certin_advisory` | One locally loaded advisory | Advisory issue date, severity and source URL. |
| `bridge_certin_cve` | One advisory × CVE | Advisory must exist in its dimension. CVE coverage is independent of NVD. |
| `fact_epss_daily` | One CVE × observed score date | Score dates must exist in `dim_date`. Some scored CVEs are outside loaded NVD scope. |
| `kev_intelligence` | One CVE in the current KEV catalogue | Inclusion records confirmed exploitation according to CISA. |
| `vulnerability_intelligence` | One loaded NVD CVE | Left joins current KEV, scores from the latest observed global EPSS date, and collected CERT-In link counts. A false KEV membership flag means absent from this catalogue snapshot. A missing EPSS value remains null. |

The raw inventory keys individual physical files by repository-relative path. Its snapshot records point from source and logical partition to these paths. NVD uses publisher SHA-256 of decompressed bytes for source identity and separately records SHA-256 of the stored gzip. The legacy CERT-In listing has filename-pair provenance and a newly measured stored-byte checksum. Repeated captures remain distinct even when their HTML content is identical.
