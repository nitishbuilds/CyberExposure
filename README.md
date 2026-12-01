# CyberExposure

An India-focused data engineering pipeline for cybersecurity vulnerability intelligence and risk prioritization.

# Problem Statement

Cybersecurity vulnerability information is distributed across multiple advisory platforms and databases. CyberExposure aims to consolidate this information into a centralized, reliable and analytics-ready data warehouse.

# Data Sources

- CERT-In — Indian government vulnerability advisories
- NVD — Vulnerability metadata and severity
- CISA KEV — Known exploited vulnerabilities
- FIRST EPSS — Exploitation probability

# Technology Stack

Currently implemented: Python, Requests, BeautifulSoup, JSON, Linux (WSL), Git.

Planned : AWS S3, Snowflake, SQL, dbt, Apache Airflow and Streamlit.

# Current Progress — Checkpoint 10%

- Development environment configured.
- CERT-In connectivity verified.
- Extracted 20 real vulnerability advisory records.
- Implemented basic HTML parsing and deduplication.
- Preserved original HTML and structured JSON snapshots.

# Engineering Roadmap

- [x] Environment setup
- [x] CERT-In listing ingestion
- [ ] Individual advisory ingestion
- [ ] Historical backfill and pagination
- [ ] Multi-source enrichment
- [ ] Cloud data lake and warehouse
- [ ] Dimensional data modeling
- [ ] Incremental processing
- [ ] Pipeline orchestration
- [ ] Data quality and observability
- [ ] Analytics dashboard

# Status

Work in progress — Checkpoint 01.

This project uses real public cybersecurity data. It does not perform vulnerability scanning or claim organization-specific exposure without authorized asset inventory.