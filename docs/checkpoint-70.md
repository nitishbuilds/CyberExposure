# Checkpoint 70 — dbt Core

**Proposed commit** `Build and test the local dbt analytical models`

Added the dbt project, PostgreSQL profile, models, metadata, and integrity tests under `analytics/`. The CVE dimension uses PostgreSQL MERGE keyed by CVE and processes staging synchronization IDs above its current high-water mark. Fact and snapshot views reuse staging rows and reflect partition replacement immediately. The freshness test checks synchronization activity separately from publisher snapshot coverage.

- `dbt build --project-dir analytics --profiles-dir analytics` completed 13 models and 31 data tests. The passing run took 9.68 s with 128,424 KiB peak RSS for the timed process.
- `dbt source freshness --project-dir analytics --profiles-dir analytics` passed for the warehouse sync source.
- An isolated Airflow fixture changed a synthetic CVE from CVSS 7.2 to 9.1. The warehouse copied one changed row and the incremental model returned 9.1.

The initial dbt build completed 42 nodes and hit two database errors in tests using JIT. The extracted PostgreSQL binary had the loader and JIT plugin but lacked its optional LLVM runtime. The local warehouse bootstrap disables JIT, and the same tests passed after reconnecting. Tests and assertions were preserved.
