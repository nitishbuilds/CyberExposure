# Checkpoint 40 — Local raw data lake

**Proposed commit** `Add local raw lake inventory and integrity checks`

Added `flagship/lake.py` and six synthetic tests. Reused existing NVD, KEV and EPSS raw paths. Touched the flagship raw writer and CERT-In capture scripts for recognizable temporary writes and future HTML deduplication. NVD annual/modified, KEV current, EPSS date and CERT-In listing/advisory partitions are represented logically in the inventory.

The inventory keeps publisher/decompressed NVD SHA-256 separate from compressed stored-byte SHA-256. It verifies legacy files in place, identifies missing, corrupt, duplicate, unlinked and incomplete files, and publishes the derived inventory atomically. A failed check leaves the previous inventory intact.

## Evidence

- Original suite in an isolated copy using `.venv/bin/python -B -m unittest discover -s flagship -p 'test_*.py' -v` passed 19/19. The test process took 1.26 s wall time with 34,336 KiB peak RSS.
- The expanded isolated suite passed 25/25, including recompressed NVD detection, legacy CERT-In, missing and malformed artifacts, failed atomic publication, and unsafe paths.
- `.venv/bin/python -B flagship/lake.py record` verified 19 files, 15 snapshot references and 144,197,457 physical bytes in 7.09 s at 23,140 KiB peak RSS. It identified one exact duplicate group of three historical CERT-In HTML files. The successful inventory reported zero issues.

The initial lake check flagged the older CERT-In listing because its index predates persisted raw path and checksum fields. Legacy index/listing pairs now link by matching capture timestamps. The recorded stored-byte hash is the first byte-level baseline for that listing. No existing files were deleted or moved.
