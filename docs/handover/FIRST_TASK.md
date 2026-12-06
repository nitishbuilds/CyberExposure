# First Codex task

> Historical instructions for the initial audit. See the current [roadmap](ROADMAP.md) and [development status](../DEVELOPMENT_STATUS.md) for the approved workflow.

Read AGENTS.md and all short documents in docs/handover (the study guide is optional reference). Continue from the existing local v0.3.0 CyberExposure implementation. Do not regenerate the project.

Perform a read-only audit of the WSL workspace and return a proposed 30 to 40 percent local data lake implementation plan. Inspect tracked code, existing checkpoint docs, Git branch/commit, dependencies and ignore rules. Confirm the pipeline fingerprint against the handover, check local data file names/sizes and inspect database schema/counts using read-only SQLite if permitted. Do not read .env or credentials, make network or cloud calls, run ingestion/recovery, install packages, modify files, change Git state, or run tests during this first task. If a check needs more permission, report it as pending.

Identify discrepancies between handover and actual repository. Present the proposed files, local partition and checksum strategy, manifest logic, reconciliation, resource/security concerns, testing plan, and exact acceptance criteria for 40 percent. Explicitly state what will remain unchanged. Do not proceed to implementation until I approve the plan. Stop after presenting the audit.

Strict zero-cost target: preserve SQLite, use local PostgreSQL downstream and separate Airflow metadata database/user, dbt Core/dbt-postgres and Streamlit. No AWS, Snowflake or cloud trials. Do not rebuild existing working raw storage.
