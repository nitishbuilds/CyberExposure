# CyberExposure

CyberExposure combines public vulnerability intelligence from NIST NVD, CISA KEV, FIRST EPSS, and Indian CERT-In advisories. It supports prioritization, historical score comparisons, source coverage, and pipeline monitoring. Its scope is the loaded public data and collected advisories.

```text
Public feeds and CERT-In captures
  → Python ingestion and local raw files
  → SQLite operational data, load manifests, and run history
  → PostgreSQL staging and synchronization state
  → dbt analytical models
  → Streamlit
```

Airflow runs the local workflow from refresh planning through reconciliation. It uses its own PostgreSQL database and role. PostgreSQL uses a private Unix socket, and the dashboard binds to localhost. All services run locally with no paid infrastructure.

## Start here

1. Follow the [local setup and runbook](docs/runbook.md) to prepare Python 3.12, PostgreSQL 16, and the isolated analytics and Airflow environments.
2. Use the existing SQLite and raw directories, or collect a small real-data scope through the [ingestion CLI](flagship/README.md). Source downloads are a separate operation.
3. Run the [offline workflow](docs/runbook.md#run-the-offline-workflow) to verify the lake, synchronize PostgreSQL, and build and test the models.
4. Open Streamlit from the [local dashboard command](docs/runbook.md#open-the-dashboard).

The data directory is local. A fresh checkout includes the source code and tests and needs actual source data for a real dashboard. Synthetic fixtures are labeled and used only for testing.

## Verified local results

The existing dataset produced matching SQLite and PostgreSQL counts.

| Source | Rows or links |
| --- | ---: |
| NVD | 219,888 CVEs |
| CISA KEV | 1,810 catalogue entries |
| FIRST EPSS | 2,073,167 scores across 5 observed dates |
| CERT-In | 5 advisory–CVE links |
| Total | 2,294,870 |

The initial PostgreSQL load copied 2,294,870 rows. An unchanged replay copied zero, and a full comparison found matching keys and replicated values. The lake verified 19 files, and dbt completed 13 models and 32 data tests. See [final validation](docs/checkpoint-100.md) for timings, resource measurements and verification limits.

## Dashboard

The screenshots show the locally validated Streamlit app using the loaded public dataset.

![CyberExposure vulnerability priorities with CVSS, EPSS and KEV evidence](docs/screenshots/01-vulnerability-priorities.png)

[Pipeline health screenshot](docs/screenshots/02-pipeline-health.png)

## Engineering notes

- [Architecture and data flow](docs/handover/ARCHITECTURE.md)
- [Data dictionary and table grains](docs/data-dictionary.md)
- [Decisions and known limitations](docs/handover/DECISIONS.md) · [Known issues](docs/handover/KNOWN_ISSUES.md)
- [Historical ingestion and memory recovery](docs/checkpoint-20.md) · [Checkpoint 30](docs/checkpoint-30.md)
- [Local lake](docs/checkpoint-40.md) · [Warehouse](docs/checkpoint-50.md) · [Dimensional model](docs/checkpoint-60.md) · [dbt](docs/checkpoint-70.md) · [Airflow](docs/checkpoint-80.md) · [Dashboard](docs/checkpoint-90.md)

NVD coverage follows the loaded feed partitions. CERT-In historical pagination remains unresolved, and the five collected EPSS dates are non-contiguous. A KEV listing indicates known exploitation per CISA. Missing EPSS or NVD matches indicate gaps in the loaded intelligence.

Validation covered the local stack and manual offline Airflow runs. Live publisher refresh, continuous production scheduling, and cloud deployment remain unverified.

## Development and attribution

Nitish scoped the project, ran the original ingestion checkpoint, and approved the downstream architecture. OpenAI Codex assisted with downstream implementation and validation.

Source content remains subject to publisher terms. The repository publishes code, summarized execution evidence, and reviewed dashboard screenshots. This product uses data from the NVD API but is not endorsed or certified by the NVD.
