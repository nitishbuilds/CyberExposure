# Incremental ingestion and recovery

> Historical checkpoint. The planned S3 step below was superseded by the [local raw data lake](checkpoint-40.md).

## Results

- 219,888 unique CVEs
- 2,073,167 historical EPSS observations
- 1,810 KEV records
- 5 CERT-In advisory-CVE links
- 19 automated tests passed

## Changes

Added a refresh module that uses persistent ingestion
state to identify required source updates.

The modified NVD feed processed 9,137 records and
increased the unique CVE count by 1,915.

Repeated executions skipped unchanged NVD and KEV data.
EPSS refresh loaded 416,792 new observations for
December 2, 2026. A subsequent run found no new dates.

Annual-feed fallback and failed-refresh recovery
were covered by automated tests.

## Limitations

Live annual catch-up remains untested.
NVD historical scope begins in 2023.
Earlier missing EPSS dates are not automatically filled.
CERT-In historical pagination remains unavailable.

## Next step

Move raw source data to an AWS S3 data lake.
