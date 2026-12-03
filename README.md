# CyberExposure

CyberExposure is a data engineering project for combining public vulnerability intelligence into a consistent, queryable dataset. It links vulnerability severity, exploitation evidence, daily exploitation probability scores and Indian CERT-In advisories through CVE identifiers.

The first version depended on CERT-In for historical data. Its archive returned an error page with HTTP 200, so I moved historical ingestion to NVD and kept CERT-In as a separate enrichment source. The current pipeline runs locally in Python and SQLite. Cloud deployment is the next phase, not part of this checkpoint.

## Data sources

| Source | Use |
| --- | --- |
| [NVD](https://nvd.nist.gov/vuln/data-feeds) | Historical CVEs and CVSS severity |
| [CISA KEV](https://github.com/cisagov/kev-data) | Vulnerabilities with known exploitation evidence |
| [FIRST EPSS](https://www.first.org/epss/) | Daily exploitation probability scores |
| [CERT-In](https://www.cert-in.org.in/) | Indian vulnerability advisory references |

## Current results

Measured in WSL Ubuntu 24.04 with Python 3.12 at checkpoint 20 (December 2026).

| Metric | Observed result |
| --- | ---: |
| Unique NVD CVEs (2023-2026 feed partitions) | 217,973 |
| EPSS observations across four dates | 1,656,375 |
| KEV catalogue entries | 1,810 |
| CERT-In advisory-CVE links | 5 |
| Total source rows and links | 1,876,163 |
| NVD CVEs matched to latest loaded EPSS date | 212,337 |
| NVD CVEs matched to KEV | 758 |
| Automated unit tests | 13 passed |

The 2026 feed originally triggered the Linux OOM killer. After switching to streaming JSON ingestion, the same feed partition loaded 101,343 rows in 10.07 seconds with 49.88 MiB peak resident memory using a verified cached file. The original process had about 2.34 GiB anonymous resident memory at termination. These are different memory measurements, not a controlled A/B benchmark. See the [checkpoint notes](docs/checkpoint-20.md) for details.

## How it works

```text
NVD / KEV / EPSS     CERT-In local snapshots
        |                      |
        +----------+-----------+
                   |
           Python ingestion
                   |
       Raw files and load manifests
                   |
             SQLite tables
                   |
         SQL reconciliation and risk signals
```

The pipeline validates CVE IDs, verifies NVD feed checksums and expected size, records source-level job status and uses transactional writes. Unchanged NVD content can be skipped using its manifest; this behavior has unit-test coverage, with live replay verification still pending at this checkpoint. A failed source does not stop other requested sources from running.

## Run locally

Python 3.12 is the tested version. SQLite is included with Python.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s flagship -p 'test_*.py' -v
python flagship/pipeline.py --nvd 2025 --kev --epss 2026-12-01
python flagship/pipeline.py --report
```

The example uses a historical EPSS snapshot that loaded successfully during development. Source availability and feed contents can change. CERT-In integration requires local detail snapshots collected with the scripts in `src/`; pass `--certin` after those files are available. Downloaded data and the SQLite database are not included in the repository.

## Repository layout

```text
src/                         CERT-In ingestion and diagnostics
flagship/pipeline.py         Multi-source ingestion and reconciliation
flagship/test_pipeline.py    Automated tests
flagship/analysis.sql        SQL analysis queries
docs/checkpoint-20.md        Engineering notes and benchmark scope
requirements.txt             Python dependencies
```

See [pipeline usage](flagship/README.md) for the schema, recovery command and historical loading examples.

## Known limitations

- CERT-In historical pagination is unresolved; only five locally collected links are in the checkpoint dataset.
- NVD coverage is limited to the loaded partitions. Some KEV entries fall outside this scope.
- EPSS observations are four selected dates, not a continuous daily history. Missing scores are unknown, not zero risk.
- Review buckets are illustrative intelligence signals, not an official risk score or company-specific patch priority. No organization asset inventory is available.
- Durable incremental catch-up, AWS S3, Snowflake, dbt, Airflow and a dashboard are planned, not deployed.

## Data and attribution

Source content remains subject to the respective publishers' terms. Raw downloads, local database files and credentials are excluded from Git. The repository contains code and aggregate results, not a redistribution of the source datasets.

This product uses data from the NVD API but is not endorsed or certified by the NVD.

## Incremental ingestion

The refresh module uses persistent ingestion state
to process new data and skip unchanged source files.

Current dataset: 219,888 unique CVEs and 2,073,167
historical EPSS observations.

All 19 automated tests pass.

See [checkpoint notes](docs/checkpoint-30.md).
