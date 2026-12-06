# Checkpoint 90 — Streamlit dashboard

**Proposed commit** `Serve vulnerability intelligence from the local warehouse`

Added `flagship/dashboard.py` and the database-backed Streamlit test in `warehouse/test_dashboard.py`. The five pages cover vulnerability priorities, CISA KEV, EPSS history, CERT-In coverage and pipeline health. The dashboard uses bound parameters, bounded SQL results, an aggregate severity/probability chart, and a short query cache. A restricted read-only role accesses the analytical models and selected operational tables.

Streamlit AppTest exercised all five pages and the KEV filter against actual PostgreSQL records. One test passed in 3.889 s, with 4.61 s wall time and 183,824 KiB peak RSS for the command. The temporary loopback Streamlit server returned a successful health check. The prioritization query returned 25 rows in a measured PostgreSQL execution time of 320.476 ms after 4.010 ms planning. Its top-N sort used 27 KiB per participating worker in that run.

The first dashboard test exposed percent characters in literal labels being interpreted as psycopg placeholders when an empty parameters tuple was passed. Executing unparameterized statements with no parameters fixed this while preserving bound filters. The final publication review captured the Priorities and Pipeline health pages in Windows Chrome.
