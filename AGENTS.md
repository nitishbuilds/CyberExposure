# CyberExposure development instructions

## Read first

Read the root README, current checkpoint and development status, and the short handover documents. Treat the actual working tree, local Git history, and measured outputs as authoritative. The 0–30% study guide is a historical reference.

## Authorized workflow

- Continue the owner-created feature branch from the existing CyberExposure repository. The owner authorized work through the remaining milestones, with internal verification gates and concise checkpoint records. Routine milestones do not require approval.
- Keep the existing SQLite schema, data, load manifests, execution history, CLI behavior, and refresh logic. Use read-only SQLite for downstream extraction and reconciliation. Tests that write use isolated synthetic fixtures. Serialize ingestion and do not recover interrupted runs while an ingestion process may be active.
- Keep the architecture zero cost and local. Use the raw lake, the SQLite operational store, PostgreSQL for analytics, a separate Airflow metadata database and role, dbt Core with dbt-postgres, and Streamlit. Use the existing ingestion environment and separate analytics and Airflow environments. Process one workload at a time where practical on the 8 GB WSL laptop.
- Obtain authorization for new external downloads, infrastructure and permissions outside the approved local setup, live source ingestion, destructive operations, or major architecture changes. Respect source terms. Protect local credentials and configuration. Inspect only safe examples, file existence and relevant code. Keep the private pre-development backup out of scope.
- Keep the production SQLite database, original raw paths and raw bytes intact during downstream development. Preserve untracked `src/ingest.py` and `src/verify_apis.py`. Keep application services local and protect data, credentials, environments, private configuration, logs and backups from publication.
- Keep all Git history and existing checkpoint tags. The owner reviews the changes before staging, committing, pushing, tagging, merging, or opening a PR. Propose checkpoint messages based on the actual work.

## Quality and handoff

Use simple, readable Python and SQL. Preserve the original tests and add focused regressions for the new behavior. At each checkpoint record implementation, files, decisions, commands, measured evidence, failures, limitations, and a proposed commit message. Report validation scope honestly and preserve the development status for resumption. Public documentation uses professional English and acknowledges AI-assisted development where relevant.
