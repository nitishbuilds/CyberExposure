# Project context and verified baseline

> This file records the 30% handover baseline. See the [final local validation](../checkpoint-100.md) for downstream results.

CyberExposure is a portfolio data engineering project for vulnerability intelligence, owned by Nitish. The original idea was to integrate Indian CERT-In advisories with NIST NVD, CISA KEV and FIRST EPSS. Broken historical CERT-In pagination forced a pivot: NVD is the historical backbone, CERT-In remains the India-specific enrichment source. This is not an exploit tool, a scanner, or an organization-specific exposure score; asset inventory is not available.

## Environment

Existing WSL Ubuntu 24.04 workspace: `~/CyberExposure`. Python virtual environment: `.venv` (Python 3.12 observed). Windows host with 8 GB RAM. GitHub repository: https://github.com/nitishbuilds/CyberExposure. Use the actual WSL folder rather than a new clone or cloud checkout. Existing ignored data and configuration must remain local. Approved revised budget: zero additional monetary cost. AWS and Snowflake deployment plans are superseded by local raw storage and PostgreSQL.

## Chronology

- Foundation: CERT-In HTTP 200 listing, 20 IDs, raw HTML and JSON saved. Git unrelated histories caused README add/add conflict; resolved without force push. v0.1.0 local tag at `7432091`.
- Individual advisory ingestion, bounded batch and data-quality audit were added. CERT-In pagination returned HTTP 200 but 929-byte error HTML with zero advisory IDs (soft 404). A separate 30-second read timeout was observed. Session and controlled retry diagnostics did not repair the broken endpoint. Historical backfill remains blocked.
- Pivot to NVD bulk feeds, KEV catalogue, EPSS snapshots and locally collected CERT-In links. EPSS parser initially rejected `#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z`; corrected UTC date normalization and tests. Source isolation preserved successful loads.
- NVD 2026 ingestion was killed. Kernel logs confirmed OOM, anonymous RSS 2,450,988 KiB. Replaced whole-feed parsing with disk-based download, streaming gzip verification, per-record JSON parsing and transactional writes. NULL detail in interrupted run reporting fixed; operator recovery marked two orphan jobs INTERRUPTED. 13 tests passed locally. Cached 2026 feed loaded 101,343 rows in 10.07 seconds, peak total RSS 51,076 KiB (49.88 MiB), exit 0, no swaps. Old anonymous RSS and new peak total RSS are different measures, not a controlled speedup comparison. v0.2.0 at `61524b0`.
- NVD modified feed loaded 9,137 records with 1,915 net new CVEs. Repeat run skipped unchanged feed; KEV skipped unchanged catalogue. `refresh.py` and its tests added persistent refresh planning, seven-day conservative catch-up threshold, 2023 onward annual fallback and bounded EPSS date batches. A refresh loaded 416,792 EPSS rows for 2026-12-02; rerun found no new EPSS dates. All 19 tests passed in 1.351 seconds on the owner's laptop. Live annual fallback not demonstrated.
- 30 percent is a roadmap milestone, not a production-readiness measurement. `2e5e357` (Add incremental refresh and downtime recovery) was committed locally and pushed to main; user terminal explicitly showed `61524b0..2e5e357 main -> main`. Local v0.3.0 tag exists. Remote tag push not confirmed. No AWS or subsequent cloud deployment evidenced.

## Last observed metrics

| Metric | Value |
|---|---:|
| NVD unique CVEs | 219,888 |
| EPSS observations | 2,073,167 |
| EPSS distinct dates | 5 |
| KEV catalogue CVEs | 1,810 |
| CERT-In advisory-CVE links | 5 |
| Total source rows and links (not distinct CVEs) | 2,294,870 |
| NVD matched KEV | 765 |
| NVD matched latest EPSS | 213,113 |
| NVD matched CERT-In | 5 |
| KEV outside loaded NVD scope | 1,045 |
| CERT-In CVEs outside loaded NVD scope | 0 |
| Automated tests | 19/19 |

EPSS dates: 2026-11-24, 11-27, 11-30, 12-01, 12-02. Earlier 313 MB database / 448 MB local data measurement preceded the fifth EPSS snapshot; do not present it as the current size. Re-measure if approved.

## Owner contributions

Nitish chose the project goal, configured WSL and Git, edited and installed scripts, ran real ingestion, collected errors and kernel evidence, verified hashes, benchmarked memory, tested and pushed checkpoints. Much code and troubleshooting strategy was AI-assisted. Keep documentation accurate about these roles. Learning goal: explain architecture, write SQL/Python, debug independently and understand warehouse/orchestration, not just publish code.

## Evidence boundary

This handover was prepared from conversation terminal outputs and available source ZIPs. The archived reliability `pipeline.py` SHA-256 matches the owner-verified value `a9ff469c3a84b3b8c505218142988016f71471556f0bc8f7a2700dd3358c8635`. The refresh archive was inspected. The current live WSL files, credentials, database and remote tag were not independently accessed. Reconcile differences rather than overwriting them. The full study guide is included for learning.

Latest owner terminal: HEAD, local v0.3.0 and local origin/main point to 2e5e357; src/ingest.py and src/verify_apis.py remain untracked. AGENTS.md and docs/handover were absent before installation. Remote tag and current database state remain unverified.
