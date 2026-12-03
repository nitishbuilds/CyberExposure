# Reliability patch

Preserves existing SQLite schema, source records, and raw files. Replaces only `flagship/pipeline.py`, `flagship/test_pipeline.py` and test evidence; adds this note.

- NVD gzip streamed to disk, uncompressed size and SHA-256 verified in chunks; JSON array consumed one record at a time. A set of seen CVE identifiers still grows with the feed, but full decompressed JSON and the full object tree are no longer retained.
- Validated cached feed reused when its digest matches current official metadata. Changed metadata may require a new download. No delete of existing data.
- SQLite upserts and load manifest remain in one transaction; parse/count/duplicate errors roll back.
- Report tolerates NULL details. Explicit `--recover-interrupted` marks RUNNING records interrupted; run only when no other pipeline process is active. The recorded recovery timestamp is not the actual stop time.

Run tests with `python -m unittest discover -s flagship -p 'test_*.py' -v`. Tests use synthetic fixtures; live 2026 feed remains to be validated. Verify suspected OOM with kernel logs; do not assume SIGKILL means OOM. Use one pipeline process at a time.

Then run `python flagship/pipeline.py --recover-interrupted --report`, followed by `python flagship/pipeline.py --nvd 2026` and `python flagship/pipeline.py --report`.
