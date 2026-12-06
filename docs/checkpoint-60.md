# Checkpoint 60 — Dimensional model

**Proposed commit** `Model vulnerability, EPSS and advisory grains in PostgreSQL`

Added dbt SQL under `analytics/models/` with grain and relationship definitions in the [data dictionary](data-dictionary.md). NVD CVEs anchor the current vulnerability intelligence view. The EPSS fact keeps one observed CVE score per date and can include CVEs outside loaded NVD coverage. CERT-In uses an advisory dimension and an advisory–CVE bridge. KEV remains the current catalogue.

Keeping a latest global EPSS snapshot prevents score dates from silently varying within a single vulnerability view. An unmatched score stays null. KEV catalogue membership records exploitation evidence as reported by CISA. An absent entry preserves the narrower meaning of absence from the loaded catalogue.

`dbt build` executed all model queries on the existing warehouse. Grain checks, advisory and date relationships, and source-to-model counts passed in the complete validation. The current NVD, EPSS, KEV and CERT-In grains reconcile to their SQLite-backed stages. Query performance for the prioritization model was measured in [checkpoint 90](checkpoint-90.md).
