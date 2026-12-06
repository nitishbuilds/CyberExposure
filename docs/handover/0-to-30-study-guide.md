> Historical study guide: any earlier AWS/Snowflake roadmap references below are superseded by AGENTS.md and the revised ROADMAP.md. Historical lessons and evidence remain unchanged.

# CyberExposure: 0% to 30% — Complete Hinglish Engineering Study Guide

Prepared for Nitish Kumar Kushwaha | Scope: local ingestion, integration, reliability and incremental refresh | Checkpoint: 4 December 2026 (IST)

## How to study this guide

Read in sequence. Pehle problem samjho, phir source, phir Python function, phir SQL model, phir failure aur solution. Har function ko bina dekhe input → processing → output mein explain karne ki practice karo. Code snippets explanatory excerpts hain, independently paste karne ke instructions nahi. Tumhare actual project ke latest working files ko replace karne ki zarurat nahi hai.

### Evidence and boundaries

- Project history is reconstructed from the conversation, user terminal outputs, checkpoint 10 and 20 notes, original source packages, the reliability-fix archive and the refresh archive. `flagship/pipeline.py` in the reliability archive has SHA-256 `a9ff469c3a84b3b8c505218142988016f71471556f0bc8f7a2700dd3358c8635`, exactly matching the fingerprint Nitish posted from WSL.
- Reference `src/` archive contains original single-advisory version. The later multi-advisory, audit and pagination scripts are explained from code in the conversation; their exact final local bytes are not independently available. The local database, raw files, final `.gitignore`, and final working tree are not directly accessible here. Counts below are from Nitish's real terminal output, not a new live download.
- 30% refers to the project's planned milestone, not a measured percentage of production readiness. v0.2.0 local main and origin/main synchronized at commit `61524b0`; remote tag was not independently confirmed. 30% functionality was tested locally; main was subsequently pushed to commit `2e5e357`, as confirmed by the owner terminal. Local v0.3.0 exists; remote tag remains unconfirmed.
- Nitish configured the environment, installed and executed scripts, edited code, pasted logs, inspected failures, verified hashes, ran tests and committed/pushed the 20% checkpoint. The assistant proposed much of the architecture and supplied the code/fixes. Do not claim every line was independently authored by Nitish. Learning and reproducing the design are still essential.
- Explanatory examples and synthetic test fixtures are labeled. None is counted as production data. Planned AWS S3, Snowflake, dbt, Airflow, Streamlit and alerting are not completed achievements.

# Part I — What are we building?

## 1. Business problem

Imagine a security analyst has to decide which software vulnerabilities deserve attention. There are many thousands of weaknesses, and their details are scattered across data sources. If analyst manually opens each source and copies rows to Excel, the process is slow, hard to repeat, difficult to audit, and easily outdated.

CyberExposure is a vulnerability intelligence data pipeline. It downloads public source records, preserves the input, extracts structured fields, validates their quality, integrates them by a shared CVE identifier and exposes SQL queries to compare severity and exploitation signals.

Original India-first design: CERT-In would provide the population of advisories; NVD, CISA KEV and EPSS would enrich the referenced CVEs. This design changed when CERT-In's public historical pagination returned an error page. Revised design: NVD is the historical backbone, CISA KEV and EPSS add global exploitation intelligence, CERT-In adds India-specific context where available. India-specific relevance is preserved, not guaranteed for all global CVEs.

Potential analytical questions: Which loaded CVEs are known exploited? Which have high EPSS? Which have high CVSS but missing probability data? Which CERT-In references also appear in KEV? Which comparable EPSS scores changed between two stored dates? Which source has failed or has not refreshed?

A critical limit: this project does not know which software is installed at a specific company, whether that company has patched, or whether a vulnerability is reachable. For organization-specific exposure you need an authorized asset inventory and vulnerability-to-asset matching. Current pipeline is intelligence, not a scanner, exploit generator, patch installer or business-loss calculator.

## 2. Four sources and core vocabulary

| Source | Format used | Key data | Role |
|---|---|---|---|
| CERT-In (Indian Computer Emergency Response Team) | HTML, then locally parsed JSON | CIVN, advisory-level severity, issue date, CVE references | Indian advisory intelligence |
| NVD (National Vulnerability Database, NIST) | gzip-compressed JSON yearly/modified feeds + text metadata | CVE, published and modified timestamps, status, CVSS | Historical backbone |
| CISA KEV (Known Exploited Vulnerabilities) | JSON catalogue from official GitHub mirror | CVE, vendor, product, date added, due date, ransomware indicator | Known exploitation evidence |
| FIRST EPSS (Exploit Prediction Scoring System) | gzip-compressed CSV with metadata comment | CVE, probability, percentile, model version, score date | Daily probability history |

CVE is an identifier, e.g. `CVE-2025-12345` (illustrative ID). It lets different publishers refer to the same vulnerability. A CIVN is a CERT-In note identifier, e.g. `CIVN-2026-0580` (actually observed listing ID). One CIVN may mention multiple CVEs, and a CVE may appear in several notes. Therefore CIVN and CVE cannot be treated as interchangeable primary keys.

CVSS is technical severity (0 to 10); EPSS is estimated probability of observing exploitation in the next 30 days (0 to 1); percentile is relative rank, not probability; KEV membership indicates known exploitation evidence in that catalogue. A missing EPSS is unknown, not zero. Absence from KEV is not proof of safety. CERT-In note severity is at advisory level; do not assign it to an individual CVE as its CVSS. KEV due dates are catalogue remediation deadlines in the relevant CISA policy context, not universal deadlines for all Indian companies.

## 3. Data engineering architecture

At 30%, actual implemented flow:

```text
CERT-In public listing -> local raw HTML + index JSON
                           -> detail HTML + parsed JSON
NVD annual / modified -> gzip files + official metadata checks
CISA KEV JSON         -> content-addressed raw snapshot
FIRST EPSS gzip CSV   -> dated content-addressed snapshots
                             |
              Python validation + normalization
                             |
          SQLite transactional tables + manifests + runs
                             |
               risk_signals SQL view + analysis.sql
                             |
                   refresh.py plans next updates
```

Future flow: raw AWS S3 storage, Snowflake analytical tables, dbt SQL transformations and tests, Airflow scheduled runs, dashboard. SQLite currently combines staging/structured storage and query layer; it is not Snowflake in disguise.

ETL = Extract, Transform, Load. Our local code extracts from HTTP and disk, transforms selected fields in Python, then loads SQLite, with additional SQL transforms at query time. ELT = Extract, Load, Transform; when we load cloud raw/staging data before dbt transformation, that part becomes ELT. Do not claim purely ELT for the current code. Batch means bounded collections processed periodically, not continuous event streaming. Streaming JSON parsing describes memory usage, not real-time Kafka streaming. We chose batch because sources are periodic publications and a student-sized machine/budget makes distributed tooling unnecessary for this scope.

# Part II — Chronological journey

## 4. Phase 0–5%: Development environment

Nitish initially tried Windows commands. Python/VS Code PATH issues and concatenated terminal commands created confusion. Windows Python 3.11.9 and Git 2.56.1 were reported during setup; the project subsequently ran inside Ubuntu 24.04 under WSL using Python 3.12.3. Linux commands like `ls` belong in Bash, not ordinary CMD. WSL runs a Linux environment on Windows. VS Code Remote WSL attaches the editor to that Linux environment. The Linux project directory is `~/CyberExposure`. WSL mounts Windows Downloads under `/mnt/c/Users/<Windows user>/Downloads`.

`python3 -m venv .venv` creates an isolated Python environment. `source .venv/bin/activate` puts its `bin` directory first in shell PATH. `which python` verifies the interpreter. `python -m pip ...` ensures package installation uses the chosen interpreter. If `(.venv)` disappears after restarting a shell, activate it again; no need to recreate the environment. This is not a container; the environment isolates Python packages, not the operating system.

Dependencies pinned from actual local environment during 20% checkpoint:

```text
requests==2.34.2
beautifulsoup4==4.15.0
python-dotenv==1.2.4
```

`requests` handles HTTP; BeautifulSoup parses HTML; python-dotenv is available for configuration, but the reference flagship code does not load `.env` or require secrets for its public sources. Standard modules `json`, `csv`, `gzip`, `hashlib`, `sqlite3`, `datetime`, `pathlib`, `re`, `logging`, `argparse`, `tempfile`, `unittest` and `time` do not need pip installation. `pip check` returned no broken requirements. Direct dependency pins are not a complete lockfile of transitive dependencies.

Git was initialized; `main` selected; local identity configured. `.gitignore` keeps `.venv`, `.env`, raw data, logs, databases and editor artifacts out of version control. `.env.example` is a safe template, not a real credentials file. README explains why/how to run. LICENSE came from remote initialization; its precise terms are not analyzed in this guide. Source license does not automatically grant redistribution rights to third-party data. Raw government pages are not published to GitHub.

## 5. Phase 5–10%: First real source and raw landing zone

First CERT-In listing request returned HTTP 200, title `VulNotesList`, about 90,291 bytes, 20 advisory IDs from `CIVN-2026-0580` through `CIVN-2026-0561`. This was one observed listing, not 20 total government advisories. HTML and JSON index snapshots were saved locally. This matters because before designing a pipeline we need to establish real source connectivity and data format.

Why save HTML? If parser is wrong or changes later, raw input can be inspected/reparsed without repeatedly hitting the source. Why save JSON? The next script can consume structured records without traversing HTML again. This is the initial raw landing layer. Filenames include UTC timestamps to distinguish snapshots.

Initial Git commit `72a0958` was created. Remote GitHub repository already had root commit `a1b281a` with README/license initialization. Normal push failed (non-fast-forward). Fetch/pull with unrelated histories led to an add/add conflict in `README.md`, while `LICENSE` was ready to commit. `git status` and `git diff --name-only --diff-filter=U` identified the conflict. `git checkout --ours README.md` retained the locally committed detailed README during that merge, and `git add README.md` marked resolution. Merge commit `7432091` retained both histories. No force push required. The decision not to merge remote README text into the final README was explicit; original remote content remains in history.

## 6. Early phase 10–20%: Individual notes, batch and audit

Listing is a directory, not the full article. We loaded the latest saved index, selected one note, verified its official detail URL, fetched HTML, extracted severity/date/CVE IDs, and saved raw HTML plus JSON. Later the loader was refactored to return all records; `main()` selects the first three and calls a separate `ingest_advisory` function sequentially with three-second delay between requests. A bounded test batch is easier to debug than downloading everything at once. A 3-second delay is an engineering choice, not official permission or a rate-limit guarantee.

Nitish edited the script manually. His partial code returned a list but still used `record['advisory_id']` as if it were a dictionary. This would cause `TypeError: list indices must be integers or slices, not str`. We separated loading and ingestion into distinct functions and updated the loop. Exact live batch terminal report was not provided; later successful `load_certin` proved some valid local details existed (5 advisory-CVE links).

Added `audit_certin.py` to validate saved data offline. It checks fields, duplicate CVEs, counts and HTML hash. This is not a second scraping job. Parser failures are flagged, not erased. This is an important separation: extract, validate, monitor.

## 7. Historical pagination failure and diagnosis

`verify_pagination.py` tried page 1 and discovered actual next link from HTML: `https://www.cert-in.org.in/VulNotesList.jsp?next=20`. Page 1 had 20 IDs (`CIVN-2026-0586` to `0567` on a later run). Page 2 returned HTTP 200 but zero extracted IDs. At first possible reasons included parser selector, missing session state or wrong server content.

Nitish inserted debug statements after parsing page 2 but over-indented one `print`. Fix: align it with surrounding statements at the same nesting level. Next run failed before page 1 with `ReadTimeout` (30 sec). We increased read timeout to 60 and added controlled `HTTPAdapter`/urllib3 `Retry` for transient failures in this diagnostic script. This did not fix the underlying page error.

Actual debug output:

```text
Page 2 HTTP status: 200
Response size: 929 bytes
Page title: Cert-In - Home Page
Redirect status codes: []
Anchor tags: 1
Advisory IDs anywhere in HTML: 0
The requested URL is not found. Click to go to Home
```

This is a soft 404: status says success, body says not found. HTTP status validation alone is insufficient. Searching all raw HTML for CIVN pattern ruled out a simple anchor selector error for that response. The exact reason why the endpoint fails is still unknown; we did not prove the entire archive is inaccessible or solve server-side pagination. We did not attempt to bypass access restrictions, guess thousands of IDs, or quietly ignore empty responses.

A proposed `incremental_certin.py` compares saved listing sets (`new`, `known`, `union`) offline. It is discovery, not download or durable per-advisory completion tracking. It was not present in later Git status and is not confirmed installed or committed. Since the live listing may move more than 20 records between checks, it cannot guarantee comprehensive history. The standalone script was a design idea, not the main 30% refresh implementation.

## 8. Architectural pivot: preserve the objective, replace the bottleneck

Nitish questioned whether a project with only a few records deserved one of two flagship resume slots. Concern was justified: a pipeline that simply moves 20 records through six tools has low engineering depth. We revised the source strategy. NVD provides official bulk feeds, KEV provides a structured catalogue, EPSS provides daily historical CSV snapshots, and CERT-In remains an enrichment source.

Why not simply abandon the project? Existing code already solved environment, raw storage, parsing, integrity and failure detection. Those skills were reusable. Why not depend only on NVD? Because then the project would lose distinct exploitation and India context. Why not use only REST API pagination for bulk history? Bulk files reduce request count and allow replay/checksum validation; APIs may be useful for future targeted catch-up. The local architecture was built before cloud deployment to avoid paying for an unvalidated data contract.

# Part III — Every script and file

## 9. Source tree (observed or reference)

```text
CyberExposure/
  .env.example
  .gitignore
  LICENSE
  README.md
  requirements.txt
  docs/checkpoint-20.md
  docs/checkpoint-30.md             # instructed; actual commit not confirmed
  src/
    certin_common.py
    verify_certin.py
    ingest_certin.py
    audit_certin.py
    verify_pagination.py
    ingest.py                     # old untested untracked script
    verify_apis.py                # old empty/untracked placeholder when observed
    incremental_certin.py         # proposed, not confirmed locally
  flagship/
    pipeline.py
    test_pipeline.py
    analysis.sql
    README.md
    RELIABILITY_FIX.md
    TEST_RESULTS.txt
    refresh.py
    test_refresh.py
  data/raw/certin/                 # local, not GitHub
  data/flagship/raw/{nvd,kev,epss}/ # local, not GitHub
  data/flagship/warehouse.sqlite3  # local database
  logs/                            # local execution logs
```

### File roles at a glance

`certin_common` is shared utilities; `verify_certin` creates index; `ingest_certin` creates details; `audit_certin` tests saved details; `verify_pagination` investigates source pagination; `pipeline` loads/integrates four sources; `test_pipeline` tests loader correctness; `analysis.sql` contains analyst queries; `refresh` chooses needed updates; `test_refresh` tests scheduling decisions. Two old experimental scripts were deliberately not committed; don't invent functions or accomplishments for them.

## 10. src/certin_common.py — shared plumbing

The reference source has `ROOT = Path(__file__).resolve().parents[1]`. `__file__` is script path, `resolve()` makes it absolute, `parents[1]` reaches repository root from `src/`. Path objects support `/` to build paths in a platform-friendly way. This avoids relying on the user's shell working directory. Constants `RAW_DIR`, `LOG_DIR`, `BASE_URL`, `LIST_URL` centralize configuration.

Imports: `json` serializes data; `logging` reports events; `re` matches identifiers; `time` provides sleep; `datetime, timezone` supply UTC timestamps; `Path` handles directories; `urljoin`, `urlparse`, `parse_qs` split/validate URL; `requests` sends HTTP. The CIVN and CVE regexes use word boundaries, digit repetitions and minimum CVE suffix length. They validate shape, not whether an identifier truly exists.

| Function | Input | Process/output |
|---|---|---|
| `configure_logging()` | none | Creates logs directory; INFO format; file + console handlers |
| `utc_now()` | none | Timezone-aware UTC datetime |
| `run_timestamp()` | none | Filename-friendly UTC timestamp including microseconds |
| `advisory_url(id, href)` | identifier and relative/absolute link | Builds URL, verifies exact HTTPS hostname/path/query and expected ID, returns accepted URL |
| `fetch_page(url, params=None)` | URL and optional query mapping | Session request, timeout, bounded retries, rejects redirect/non-200/empty response, returns response |
| `write_bytes(path, content)` | path, bytes | Creates parent, writes temporary file, replaces target |
| `write_json(path, data)` | path, list/dict | Serializes JSON, UTF-8, delegates to write_bytes |

`advisory_url` checks `pageid=PUBVLNOTES01`, `VLCODE=expected ID`, exact netloc `www.cert-in.org.in`, path `/s2cMainServlet` and scheme `https`. It is defensive URL allowlisting, not generic URL scraping. `fetch_page` tries at most 3 attempts on connection/timeouts or selected 5xx without server-requested delay; sleeps 1 then 2 seconds between such attempts. Stops on forbidden or rate limits; does not auto-follow redirects. Timeout tuple `(10,60)` means connect timeout/read timeout, not a guaranteed 70-second total deadline. `raise_for_status` detects HTTP 4xx/5xx, but cannot detect soft 404; callers must validate content too.

`write_bytes`: `temporary.replace(path)` publishes completed file only after writing temp. Atomic rename reduces visibility of partial content on the same filesystem, but no explicit fsync or concurrent-writer coordination is implemented. `write_json`: `ensure_ascii=False` preserves Unicode characters. A shared helper avoids duplicated retry and storage code across CERT-In scripts (DRY: don't repeat yourself).

## 11. src/verify_certin.py — listing extraction

Input: public year-specific page; output: raw listing HTML and structured JSON index in `data/raw/certin/`.

`extract_index(html)`:

1. BeautifulSoup builds a navigable HTML tree from bytes. `find_all('a', href=True)` finds anchors with links.
2. `get_text(' ', strip=True)` extracts visible title and trims spaces. Regex `.search(title)` detects the advisory identifier. Non-matching links are ignored with `continue`.
3. `match.group()` extracts ID; `advisory_url` validates its target. Dictionary keyed by note ID prevents duplicate entries; conflicting URLs for same ID raise error.
4. If dictionary remains empty, raise `ValueError` instead of treating a bad page as a valid empty dataset. `list(records.values())` returns list of dictionaries.

`main()` uses `argparse` (`--year`, default UTC current year), configures logging, calls `fetch_page` with query params, saves original HTML, extracts records, computes SHA-256 and adds lineage fields to each row, writes JSON and prints/logs counts. Example fields: `advisory_id`, `title`, `href`, `source_url`, `listing_url`, `listing_raw_path`, `listing_sha256`, `ingested_at`.

`if __name__ == '__main__'` means execute entry point when invoked as script; importing it for tests does not execute main. Outer `try/except` logs traceback and re-raises, so failure exit is visible. Raw HTML saved before extraction means diagnostic evidence may survive parse failure.

## 12. src/ingest_certin.py — advisory detail extraction

Input: latest saved JSON index. Output: timestamped HTML and parsed JSON in `data/raw/certin/details/<CIVN>/`. Reference ZIP has single-record `load_first_advisory()`. Later chat revision used `load_advisories()` and `ingest_advisory()`.

`load_advisories()` sorts `index_*.json`, checks presence, reads newest by filename and validates nonempty list, dictionary records, required keys. Timestamped names are intended to sort chronologically; if a file uses a nonstandard name this assumption can fail. Returning `(records, index_path)` is tuple unpacking. `list[dict]` is a type hint; not automatic runtime enforcement. `with file.open(...)` closes the file when the block ends.

`parse_advisory(html, note_id)` uses BeautifulSoup to get text. It normalizes whitespace for expected heading check. Regex extracts severity (`CRITICAL|HIGH|MEDIUM|LOW`) and original issue date in textual format. `re.IGNORECASE` handles case variations. `CVE_PATTERN.findall(text)` returns all matching strings; `set` removes duplicates; `sorted` makes output stable. `None` means field not parsed; missing date or severity produces a warning later, not a fabricated value.

`ingest_advisory(record, index_path)`: read ID/href, validate and fetch, create paths, save HTML, parse, add source URL, source index path, raw path, hash and ingestion timestamp, warn for missing fields, save JSON and log count. `dict.update` merges fields. Hash fingerprint is computed from raw response bytes. `main()` takes `records[:BATCH_SIZE]` where batch size 3. `enumerate(..., start=1)` returns index plus item. `time.sleep(REQUEST_DELAY)` between records; no unnecessary wait after last. Fail-fast if one detail raises; this original CERT-In batch does not isolate per-advisory failures or deduplicate rerun snapshots.

The partial-edit bug: Python list indexing accepts integer/slice, not a field name. Old `record = records[0]` semantics no longer valid after returning whole list. Correct separation: list loader returns many, loop selects one dict each iteration, single-note function handles one dict. This is a good example of type/data-contract awareness.

## 13. src/audit_certin.py — data quality on local files

Input: latest JSON detail per advisory directory. No HTTP. `validate_record(record)` accumulates errors rather than crashing at the first missing field. Checks ID presence, allowed severity set, date presence, CVE list type and string elements, duplicate entries, `cve_count` equality, regex fullmatch and raw HTML file existence/hash. `main()` loops `CIVN-*` folders, checks JSON presence, calls validation, compares record ID to folder, counts passed/review, prints pass rate. No available details raises `RuntimeError`; failed validation exits nonzero with `SystemExit(1)`.

Important distinctions: presence check is not full calendar validation; a hash only shows the file matches recorded bytes, not that a claim is true; parser may be wrong even if hash matches. A note without CVE may be legitimate but this audit flags for review. Audit uses latest saved snapshot, not all snapshots, and cannot prove full archive completeness. No exact live audit pass percentage was shown; do not invent it.

## 14. src/verify_pagination.py — diagnostic, not working backfill

`extract_advisory_ids(soup)` iterates anchors and returns unique IDs in listing order. `find_next_page(soup,current_url)` locates visible label starting with 'next', resolves relative link via `urljoin`, validates scheme/host. `create_session()` adds HTTPAdapter with Retry(total=2, connect=2, read=2, backoff_factor=2, selected 5xx, GET); `requests.Session` can reuse cookies/connections. This is separate from the common helper and flagship downloader. `main()` downloads first page, validates IDs, waits, requests second URL, prints debug metrics and checks unique/new IDs. The diagnostics show final URL, content type, size, page title, redirect history, number of anchors, raw IDs and first 2,000 characters of visible content.

Set intersection `&` = common; subtraction `-` = new; union `|` = unique combined. If page two has no new IDs, fail. The diagnostic script did its job: detected source failure; pagination itself was not fixed. A future approved historical access mechanism is needed to fill the gap. The retry policy cannot repair a HTTP 200 body containing a page-not-found message.

## 15. src/incremental_certin.py — proposed offline discovery

The chat-proposed `load_index` validates JSON list and IDs; `main` reads earlier indexes into `known_ids`, reads latest into `latest_ids`, computes difference/intersection/union. This would find newly discovered IDs but not guarantee successful detail ingestion. Example: discovered yesterday but failed detail download still looks known today. A proper queue needs per-ID completion state and retry/revision policies. This proposed script is not verified in the working repo; actual recurring refresh at 30% uses `flagship/refresh.py` for NVD/KEV/EPSS, not CERT-In discovery.

## 16. flagship/pipeline.py — the core ingestion engine

This file is the most important interview subject. Verified reference is 475 lines, fingerprint noted at the start. It uses Python standard modules and requests; no Pandas, Spark, Kafka, external database driver or ijson is required by this implementation. SQLite stores local structured data. `ROOT` / `DATA` locate `data/flagship`, constants `NVD`, `KEV`, `EPSS` hold public URLs, `CVE` regex validates IDs.

### 16.1 Database setup and schema

`connect(path)` creates parent directory, opens sqlite3 with 30-second lock timeout and executes SCHEMA. `CREATE TABLE IF NOT EXISTS` makes initialization repeatable but is not a schema migration system. Connection object must close when done. A SQLite database is a file-backed relational engine; it supports SQL and transactions, not a distributed cloud warehouse.

| Table | Grain (one row means) | Primary key | Why |
|---|---|---|---|
| `nvd` | Current selected metadata for one CVE | `cve` | No duplicate CVEs, latest version maintained |
| `kev` | One CVE in current KEV catalogue | `cve` | Current known exploitation membership |
| `epss` | One CVE on one score date | `(cve, score_date)` | Multiple dates per CVE, same-day duplicates prevented |
| `certin` | One advisory-to-CVE relationship | `(advisory,cve)` | Many-to-many linking |
| `loads` | A successfully processed source content version | `(source, partition_id, digest)` | Idempotency and provenance |
| `runs` | One execution attempt | `id` integer primary key | Operational monitoring, including failures and skips |
| `risk_signals` | SQL query result per NVD CVE | Derived view | Join enrichment without storing duplicate result table |

`nvd` contains published/modified text, status, CVSS score/version/source/type and digest. `kev` contains vendor/product, date added, due date, ransomware indicator and digest. `epss` contains numeric score and percentile (CHECK 0–1), model and digest. `certin` stores issue date, severity, source URL and digest. `loads` records URL, loaded timestamp and row count. `runs` records source/partition, start/finish, status/detail. Foreign keys across independent sources are intentionally not enforced: EPSS may contain a CVE outside NVD loaded scope. NVD and KEV tables are current state, not complete version history; raw snapshots and manifests retain versions. EPSS retains dated observations, not every overwritten same-day revision in structured rows.

### 16.2 Helper functions: transport, identity, integrity

`now()` returns timezone-aware UTC ISO string; `sha(data)` returns SHA-256 hex digest; `check_cve(value)` rejects non-string or regex mismatch. `download(url, limit=350_000_000)` uses `requests.get(..., stream=True, timeout=(15,90))`, raises HTTP errors, reads 1 MiB chunks, enforces compressed download size cap, then joins parts into bytes. Note: this generic function still accumulates compressed bytes in RAM. It does not automatically retry. Optimized NVD large-file path uses a separate disk-streaming function. Avoid claiming blanket automatic retries or constant memory for every source.

`raw_store(data, root, source, digest, suffix)` creates raw source directory, names file by digest, checks existing file content against incoming bytes, writes to a temporary file and renames. Content-addressed storage lets same content reuse same filename; modified content gets new filename. NVD digest is of uncompressed JSON per metadata, while KEV/EPSS digest is of exact downloaded bytes. Different domains, same hashing algorithm. `already(db,source,partition,digest)` queries loads with bound `?` params, avoiding SQL string interpolation; `manifest` inserts successful content version record.

SHA-256 is one-way hashing, not encryption. 64 hex characters represent 256 bits. A checksum mismatch means unexpected bytes, not necessarily malicious tampering. NVD comparison to published checksum tests consistency with official metadata; KEV/EPSS content hashes identify locally downloaded versions, not independently authenticated provider signatures.

### 16.3 CVSS and NVD normalization

`metric(cve)` looks for available `cvssMetricV40`, V31, V30, V2 in that priority. Within each version it prefers Primary then NVD source then source string for deterministic selection. Returns `(score,version,source,type)` for first available valid score. Checks 0–10. If absent, returns four `None` values. This is a project selection rule, not a universal policy that newer version is always more correct. We retain source/version so interpretation is possible.

`nvd_rows(payload,digest)` validates nonempty `vulnerabilities` list, optional `totalResults` count, duplicate CVE IDs, ISO-formatted timestamps. For each entry unwraps `item['cve']` and yields tuple of selected fields. `yield` creates generator behavior: next item produced on demand. Earlier code called this after loading whole JSON, which still occupied memory. Later `stream_nvd_rows` feeds this function one entry at a time. Only selected columns loaded; full original JSON remains raw. It does not store full descriptions, affected product configurations or CPE matching in structured NVD at current stage.

### 16.4 Why the initial memory-intensive implementation failed

Original `load_nvd` obtained `.meta`, downloaded gzip bytes, decompressed entire JSON with `f.read(...)`, saved compressed raw file, then `json.loads(content)` created nested Python objects in memory. Peak process memory can contain compressed bytes, decompressed bytes, decoded strings, dictionary/list/object overhead and validation structures. A gzip size of tens of MB can expand hundreds of MB; object tree adds more. A `yield` after `json.loads` does not undo that allocation.

2025 load succeeded with 45,727 rows; 2023 with 31,519, 2024 with 39,384. 2026 run printed `Killed`. The shell alone did not prove why; Nitish checked kernel logs. `dmesg` showed Linux OOM killer terminated PID 10853 Python at anonymous RSS 2,450,988 KiB, virtual memory 2,482,356 KiB. Memory exhaustion confirmed. Do not attribute this to CERT-In or a syntax error. More RAM/swap would mask the issue but not fix the design.

### 16.5 Optimized streaming implementation (function by function)

`JsonStream.__init__(stream)` holds the text stream, buffer, EOF flag and `json.JSONDecoder` object. `fill()` reads 65,536 characters; `peek()` strips whitespace and fills until next character or EOF; `take(token)` checks punctuation (`{`, `}`, `[`, `]`, `:`, `,`) and consumes it; `value()` calls `raw_decode` to parse a single JSON value, keeps unconsumed suffix, requests more data if incomplete, and bounds individual values to roughly 16 million characters. This is a custom incremental parser specialized to the feed's structure, not an industrial general-purpose streaming JSON library. It has parsing/size limitations and would need more fuzz/integration tests for other payloads.

`stream_nvd_rows(path,digest)` opens gzip in text mode, enters top-level JSON object, tracks seen keys and IDs, locates `vulnerabilities` array, reads one entry, passes it through `nvd_rows`, yields row, increments count. Reads other top-level values including `totalResults`. Rejects duplicate keys/IDs, trailing data, empty feed and count mismatch. The count check at the end can fail after some rows were yielded; enclosing SQL transaction ensures no partial successful load. Seen-ID set grows with record count, so this is not strictly O(1) memory. The significant improvement is avoiding whole-feed object materialization.

`verify_nvd_file(path,info,digest)` checks positive declared uncompressed size up to 650,000,000 bytes, opens gzip binary stream, reads 1 MiB chunks, updates SHA-256 incrementally, verifies actual size and final digest. Does not keep entire uncompressed payload. `download_nvd_file(url,path,get)` streams compressed chunks directly to file with size limit; injected `get` permits synthetic tests without network. Normal network path uses request timeout and no access bypass.

`load_nvd` orchestration:

```text
GET metadata -> validate expected digest -> check loads manifest
  unchanged already loaded -> SKIPPED (no feed redownload)
  else verified cached file exists -> reuse after size/hash validation
  else download into .part -> verify -> rename to final hash filename
  -> stream rows -> executemany UPSERT in transaction
  -> insert loads manifest in same transaction -> return LOADED count
```

`counted_rows` wraps generator and increments enclosing variable using `nonlocal`. `db.executemany` consumes tuples incrementally. `with db` commits if block succeeds and rolls back on exception. A data validation failure halfway does not leave manifest falsely saying complete. It does not roll back previously successful sources; each source load is independent. A killed process can leave raw files or RUNNING metadata, handled separately.

UPSERT uses `INSERT ... ON CONFLICT(cve) DO UPDATE ... WHERE excluded.modified >= nvd.modified`. Primary key means one row per CVE. `excluded` is incoming row. Older modified timestamp must not overwrite newer row. Equal timestamp can overwrite (no separate deterministic tie-breaker). Dates are compared as stored text, appropriate only if consistently formatted; code parses for validity but does not normalize all NVD timestamp strings before comparison. This is a known caveat. Counts `LOADED N` represent rows processed, not newly inserted rows. Manifest skip assumes database state not manually deleted or altered.

### 16.6 load_kev — current catalogue replacement

Fetch JSON bytes, calculate digest; if previously loaded digest is also current in table, skip. `json.loads` parses catalogue, validate count matches `vulnerabilities`, reject duplicates, parse date strings, make rows. `raw_store` preserves version. Transaction deletes old `kev`, inserts entire current catalogue, records manifest if not already present. This is snapshot replacement, not append; it handles removals from catalogue. If failure occurs, old table should remain through rollback. Raw snapshot history exists; structured KEV table only latest. Because catalogue is modest (1,810 rows in observed run), list-based parsing is acceptable here. A change that reverts to previously loaded digest is re-applied if not current.

### 16.7 epss_rows and load_epss — dated CSV snapshots

EPSS input is gzip CSV with a first metadata comment, e.g. observed real header `#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z`. Initial parser expected score_date exactly `YYYY-MM-DD`. Download was successful, but parser rejected timestamp. Fix: split metadata by comma, then `split(':',1)` (important: time includes colons). Date-only format parses using `date.fromisoformat`; otherwise parse datetime, convert Z to +00:00, require timezone, normalize UTC, take date. Require requested date match and nonempty model. Wrong date rejected instead of relabeling dataset.

`gzip.GzipFile` wraps `io.BytesIO` compressed bytes; `TextIOWrapper` decodes text; `csv.DictReader` maps column names to values. Validate required `cve`, `epss`, `percentile` columns; CVE shape/unique per snapshot; cast floats and check both 0–1. `yield` row `(cve,score_date,score,percentile,model,digest)`. Empty file is invalid. Model version allows comparisons to account for model revisions.

`load_epss` validates requested date, downloads dated file, computes compressed-byte digest, skips if manifest + current date rows match. Store raw. Transaction deletes only rows for that date, inserts validated rows from generator, counts actual rows, writes manifest. Other dates remain. Composite PK means same CVE on multiple dates is valid history, not duplication. Same-day changed content replaces that date; raw old version remains. Generic downloader retains compressed bytes; no need to claim EPSS is fully constant-memory. Partial daily refresh failure rolls back the affected date, then refresh policy can retry later.

### 16.8 load_certin — bridge Indian advisories to CVEs

No new HTTP call; reads newest locally parsed JSON from each `CIVN-*` folder. Checks ID matches folder and pattern; resolves raw path inside repo and validates hash; checks count and duplicate CVEs. For each CVE, creates one relation row with note-level severity, date, source URL and raw hash. Transaction per advisory deletes old relations and inserts new. Empty CVE list is skipped; if no usable rows loaded, raises. There is no `loads` manifest insert for CERT-In in this implementation; `runs` still records local ingestion attempt. Per-advisory commits mean whole CERT-In batch is not a single atomic transaction; earlier advisory rows may survive a later failure. No automatic removal of folders no longer present or deletion of old mappings when new detail has empty CVEs. At current scope exactly five links loaded and matched NVD. Do not say five distinct notes or five global Indian vulnerabilities without counting distinct IDs.

### 16.9 Operational state: run_job, report, recover_interrupted, main

`run_job(db,source,partition,fn)` writes RUNNING in committed transaction, captures job ID, executes callable, sets status SUCCESS or SKIPPED from returned detail string, catches Exception to set FAILED with type/message, commits finished status/detail. Returns bool. The main loop continues to other jobs even if one returns false, so EPSS failure did not stop CERT-In. Whole script exit code 1 if any attempted job failed; reports still generated. It catches normal exceptions, not SIGKILL. Keyboard interrupts or process kills can leave RUNNING.

`report(db)` runs aggregate SQL for source counts, matches, unmatched scope and latest run per source/partition (MAX(id) grouping). Earlier implementation did `' | '.join(row)`; a killed run had NULL detail which sqlite returned as Python `None`. Python join requires strings. Fix `str(value) if value is not None else '(no detail recorded)'` makes it NULL-safe. Report is a diagnostic, not independent source completeness verification.

`recover_interrupted(db)` explicitly marks orphan RUNNING rows INTERRUPTED and records operator recovery timestamp and unknown actual stop time. It does not restart work automatically; subsequent loader execution reprocesses/reuses cache. Only use when no other active pipeline process exists, otherwise could mark a legitimate job interrupted. In actual run 2 interrupted rows recovered. No leases/heartbeats/distributed locking yet.

`main()` uses argparse flags `--nvd` (one or more years or modified), `--kev`, `--epss` (dates), `--certin`, `--report`, `--recover-interrupted`. Validates at least one flag, configures logging, opens DB, runs recovery if requested then jobs in order NVD, KEV, EPSS, CERT-In, calls report, finally closes DB. `lambda` wraps a callable so run_job can call it later; here invocation is synchronous within loop. `raise SystemExit(main())` passes 0/1 exit to shell. No scheduling service or Airflow yet.


## 17. flagship/analysis.sql — make the data useful

The database is not just a storage folder. SQL turns the independent datasets into usable intelligence. `risk_signals` is a normal SQLite view, a saved SELECT definition, not a separately materialized table. It starts with NVD because NVD is our loaded vulnerability population. It LEFT JOINs KEV, the latest available EPSS date, and an aggregated CERT-In mapping on the shared CVE key. A LEFT JOIN preserves a CVE even when enrichment is absent. An INNER JOIN would silently drop those CVEs. CERT-In is grouped by CVE before joining so one vulnerability mentioned by multiple advisories does not multiply risk-view rows.

The actual CASE expression gives mutually exclusive review buckets in this order: `REJECTED`, `KEV_LISTED`, `EPSS_GE_0_5`, `CVSS_GE_9`, `OTHER_OR_UNKNOWN`. For example, a known exploited CVE with EPSS 0.8 lands in KEV_LISTED, not both categories. The thresholds 0.5 and 9 are project heuristics, not a validated company risk model. A row with NULL CVSS/EPSS should not be described as safe. `in_kev=0` means no KEV match, not that exploitation is impossible.

The four queries in the reference `analysis.sql` are:

1. Count CVEs in each `review_bucket` using GROUP BY and COUNT(*), order highest count first. `GROUP BY 1` means the first selected column, `ORDER BY 2 DESC` means descending second selected column.
2. Select Indian-linked CVEs (`certin_advisory_count > 0`), exclude rejected entries, order KEV first and then higher EPSS and CVSS. This is an analytical ranking for review, not an automated patch decision. NULL status is also excluded by `status <> 'Rejected'` due to SQL three-valued logic.
3. Use a CTE (`WITH dates AS ...`) to calculate first and last EPSS snapshot dates. Self-join EPSS rows on the same CVE and model version; compare only those with both endpoint dates and a loaded NVD record, calculate `b.score-a.score`, return top 25 changes. `CROSS JOIN dates` combines each candidate with the one-row date summary. Model changes and missing endpoints are excluded. Five snapshot dates are available, not an uninterrupted daily series.
4. Read `runs` ordered by descending ID. This is an operational monitoring query: which source or partition failed, when did it start and finish, what was its error? It does not hide one source's failure behind another's success.

Example read-only exploration without requiring the SQLite CLI (run from project root, virtual environment active):

```bash
python - <<'PY'
import sqlite3
from pathlib import Path
path = Path('data/flagship/warehouse.sqlite3').resolve()
with sqlite3.connect(path.as_uri() + '?mode=ro', uri=True) as db:
    for row in db.execute('SELECT review_bucket, COUNT(*) FROM risk_signals GROUP BY review_bucket'):
        print(row)
PY
```

No fabricated results are given for these analytical queries: the user posted reconciliation counts, not actual review-bucket counts or top-25 output.

## 18. flagship/test_pipeline.py — how the 13 tests work

A unit test is a reproducible check of behavior with known inputs. It is not a real-source download. `unittest.TestCase` provides assertions, `setUp` creates a temporary directory and database for each test, `tearDown` closes and removes them. The fixture helper creates a small synthetic NVD JSON document, compresses it, and constructs matching size/hash metadata. `getter` injects a function that returns fixture bytes instead of the Internet response. This is dependency injection: business logic can be tested independently of live services.

| Actual test function | Behavior tested and why |
|---|---|
| test_nvd_idempotency_and_update | First load succeeds; repeated digest skips; newer modified record updates score; older record cannot overwrite it. One unique CVE remains. |
| test_checksum_failure | Invalid official-style digest causes exception; no successful manifest entry. |
| test_stream_large_entry_and_cached_feed | A long description crosses parser buffer boundaries; totalResults after the array works; cached valid feed is reused without downloading it again. |
| test_stream_count_mismatch_rolls_back | Declared result count differs from parsed rows; NVD rows and manifest remain empty. |
| test_stream_duplicate_rolls_back | Repeated CVE within feed rejected; transaction rollback. |
| test_interrupted_report_and_recovery | RUNNING row with NULL detail displays safely; recovery changes it to INTERRUPTED; second recovery does nothing. |
| test_kev_replay | Same KEV digest skips and does not duplicate catalogue rows. |
| test_epss_and_join | Two dates for one CVE both survive; latest EPSS joins the NVD view and returns appropriate review bucket. |
| test_epss_live_metadata_format | Actual observed timestamp metadata format accepted; date normalized; same snapshot skips. |
| test_epss_wrong_date_rejected | File date differs from requested partition; refuses the load. |
| test_epss_transaction_rollback | Duplicate CVE within one daily snapshot triggers rollback. |
| test_failure_isolation | A synthetic failed job returns false; subsequent successful job continues and both statuses persist. |
| test_certin_join | Local advisory maps to CVE without duplicate links; altered raw HTML causes digest validation failure. |

The log `example/a: FAILED | RuntimeError: test failure` is intentional in the failure-isolation test. The final `Ran 13 tests ... OK` is the verdict. This is different from an unexpected exception in a live job. Later six refresh tests brought the total to 19.

# Part IV — The 20% milestone and performance story

## 19. Actual live ingestion chronology

The revised pipeline first loaded NVD 2025 (45,727), KEV (1,810) and five CERT-In links from local snapshots. EPSS failed after receiving the actual metadata with a timestamp. We fixed the parser, then loaded daily snapshots. NVD 2023 (31,519) and 2024 (39,384) were successful. During 2026 load the OS killed Python. The earlier partitions remained in SQLite. Initial successful historical scope was 116,630 CVEs. EPSS subsequently contained 1,656,375 rows across 24, 27, 30 November and 1 December 2026. Report crashed on NULL from the interrupted NVD run. We fixed both ingestion and reporting rather than deleting the database.

Nitish used `sudo dmesg -T | grep -Ei 'out of memory|oom-kill|killed process' | tail -10` to verify the cause. Kernel output showed PID 10853, `anon-rss:2450988kB` and `Out of memory: Killed process`. That is actual root cause evidence, not a guess based on RAM size. The old full-file Python object approach consumed memory; the new incremental parser uses much less. The initial VS Code WSL disconnect and old code traceback also showed the corrected archive had not yet been applied in the active project. Nitish extracted the fix, verified the recovery argument and the exact SHA-256, recovered two interrupted runs and ran all 13 tests successfully. No reason to reinstall Python or delete the warehouse.

The 2026 feed retest reused the cached verified file and loaded 101,343 rows. `/usr/bin/time -v` measured elapsed time 10.07 sec, maximum RSS 51,076 KiB (49.88 MiB), zero swaps and exit status zero. Old anonymous RSS at termination was 2,393.54 MiB. Approximate observed ratio is 47.99 to 1, about 97.9% lower, but the metrics are not identical and the new run reused a cache. Do not claim an exact controlled memory benchmark or 48 times faster. The old run did not complete, so a speed-up comparison cannot be calculated. The new cached-feed throughput was about 10,064 rows/sec including metadata request and report, not a fresh-download benchmark.

20% reconciliation: 217,973 unique CVEs, 1,656,375 EPSS observations, 1,810 KEV rows, five CERT-In links; sum 1,876,163 source rows/links (not unique vulnerabilities). NVD matched 758 KEV and 212,337 latest EPSS; all five collected CERT-In CVEs matched after the 2026 feed load. A significant portion of KEV remained outside the chosen historical scope. The difference is coverage, not necessarily bad joins.

## 20. Git checkpoint v0.2.0

Nitish saved documentation, pinned package versions from the actual environment, ran pip check (no broken requirements), and staged only code and docs. `data/flagship` originally appeared untracked, indicating missing ignore coverage. Adding `/data/` kept compressed datasets and SQLite out of Git. `git check-ignore -v data/flagship/warehouse.sqlite3` proved the matching rule. `.vscode`, cache, `.env` and logs were excluded. `src/ingest.py` and `src/verify_apis.py` remained untracked and not part of the checkpoint.

`git add` stages content; `git commit` creates a local snapshot; `git push` publishes committed history; `git tag` labels a commit. `git status` and `git log` showed commit `61524b0` at `HEAD -> main`, `origin/main` and local `v0.2.0`. Thus the 20% branch push is evidenced, remote tag needs `git ls-remote --tags origin` to confirm. The earlier v0.1.0 merge is `7432091`. Never force-push to hide genuine development history. Keep the raw database outside Git (large, generated, may carry redistribution restrictions). Git checkpoint does not back up the database; use SQLite's backup API when a database backup is needed.

# Part V — 20% to 30%: incremental refresh

## 21. Why full reloads are wasteful

Every daily run downloading all annual files again is unnecessary if the source has a modified feed. Modified NVD includes recent updates, including older CVEs that changed, not just newly published CVEs. The `loads` table stores a successful digest and source/partition identity. Compare metadata digest before downloading a large feed. If unchanged and already applied, mark SKIPPED; if changed, verify the file and upsert records. This is content-based idempotency. Idempotency means re-applying the same input produces the same intended data state, not that there are zero additional operational run logs.

Actual 3 December UTC run processed 9,137 modified-feed rows. Unique CVEs increased from 217,973 to 219,888 (net +1,915); remaining 7,222 processed rows did not increase unique count, but do not assume all were changed in the database: they may be existing, older or equal-timestamp records. Running again read metadata and reported SKIPPED unchanged feed, count unchanged. KEV refresh downloaded the catalogue, checked content and skipped. This is actual live replay verification; the unit tests also cover newer/older record behavior. At this stage local flagship folder was reported 448M and database 313M; these measurements preceded the fifth EPSS snapshot.

## 22. flagship/refresh.py — operational refresh controller, function by function

This module does not reimplement parsing or networking. It imports `DATA`, `connect`, `load_nvd`, `load_kev`, `load_epss`, `run_job`, `report` from the existing pipeline. This is modular design and code reuse. It has a planning stage and an execution stage. It is a manually invoked CLI; Airflow scheduling is not yet deployed. Constants: `FIRST_YEAR=2023`, `MAX_GAP=timedelta(days=7)`, `MAX_EPSS_DAYS=7`. Seven-day threshold is our conservative project policy for limited modified-feed coverage, not a guarantee of exact source retention.

### 22.1 refresh_plan(db, now, through)

- Reject cutoff >= today in UTC. Today's EPSS publication might be incomplete/unavailable; previous day is a conservative default.
- Run SQL `MAX(started_at)` over NVD/modified runs with status SUCCESS or SKIPPED. A successful unchanged check is still a valid freshness check. FAILED and INTERRUPTED are not valid watermarks. This is a check-time watermark, not a source-event timestamp or a per-CVE offset. The code uses stored start time, not finish time.
- Parse timestamp via `datetime.fromisoformat`. Reject naive timestamp or one after current UTC time to catch invalid clocks/state.
- Build year strings from 2023 through current UTC year. Read distinct loaded NVD partitions from `loads`. If last check is absent or at least seven days old, plan all scoped annual feeds. Otherwise plan missing annual partitions only. Each yearly loader can skip unchanged files. Annual feeds provide a bounded catch-up path, not complete older historical coverage for pre-2023 CVEs.
- Read `MAX(score_date)` from EPSS. Start next day if existing snapshots; otherwise start at requested cutoff. Iterate dates until cutoff or seven entries. Return annual list, daily list, last check string, and `more` flag for remaining work. It does not search for older gaps before latest date. Here cutoff 2 Dec yielded one new date because latest prior date was 1 Dec.

Python concepts: `datetime` represents time + date, `date` only day, `timedelta(days=1)` represents duration; `range` end exclusive, hence now.year+1; set comprehension makes membership checks easy; SQL MAX returns NULL if no matching rows, hence the `None` handling; list length limits work per run. No external scheduler required for this logic.

### 22.2 execute_refresh(db, annual, days)

For each planned annual year, call `run_job` and keep an aggregate success boolean. If all annual jobs succeed/skip, run NVD modified. If one annual job fails, defer modified so a successful current check cannot mask an incomplete catch-up. KEV runs independently regardless of NVD failure. EPSS dates are processed in sequence; stop on first failed date, so later dates do not advance MAX(score_date) past the failure. Successful prior dates persist and next run can retry. Overall result false if any required job fails; shell exit status signals it.

This is simple dependency control, failure isolation and state-based restart. `lambda: load_nvd(db, DATA, year)` passes a callable to `run_job`. Here `run_job` calls it synchronously inside the current iteration; storing it for asynchronous execution later would require care about late binding. There is no concurrency or scheduler lock, so avoid simultaneous refresh runs. CERT-In is not automatically refreshed by this module yet. Annual fallback catches up configured years only; there is no full-window NVD API catch-up for older CVEs. In addition, a user manually running `pipeline.py --nvd modified` outside the controller could advance the watermark without the controller's annual fallback; operationally use the controller consistently.

### 22.3 main()

`--plan` shows planned work without network downloads (opening database may initialize schema); `--through YYYY-MM-DD` controls only EPSS cutoff, not an as-of cutoff for NVD/KEV. Default is previous UTC day. Open existing warehouse, calculate plan, display each source's proposed action and additional date backlog flag, return zero for plan. Execute otherwise, report database, return 0/1, always close connection in finally. This is a command-line controller, not an independent service.

```text
Read persisted state -> Determine stale/missing years and EPSS dates
-> Plan only OR execute annual catch-up -> Modified NVD (if annual success)
-> Independent KEV check -> EPSS chronological dates (stop on failure)
-> Reconcile -> Exit status
```

## 23. flagship/test_refresh.py — six more tests

`setUp` creates SQLite `:memory:` database and applies the same SCHEMA as pipeline; seeds four annual manifests and one synthetic EPSS record. Fixed UTC date makes results deterministic. `run_record` inserts synthetic run state. `unittest.mock.patch` replaces `refresh.run_job` so failures can be simulated without contacting sources.

| Actual test function | What it proves |
|---|---|
| test_recent_skip_is_valid_check | Recent SKIPPED NVD check counts as fresh; planned EPSS dates are correct. |
| test_stale_check_refreshes_scope | Old successful check plus recent failed check triggers all 2023–2026 annual partitions. |
| test_missing_year | Recent successful check but missing 2024 manifest triggers that year only. |
| test_epss_batch_limit | At most seven dates returned per run, more-work flag true for remaining dates. |
| test_future_cutoff_rejected | Today's cutoff rejected. |
| test_failed_catchup_and_epss_do_not_advance | Simulate annual failure, successful KEV, failed first EPSS date; modified and subsequent EPSS dates not called. |

All 19 tests (13 pipeline + 6 refresh) passed on the user's WSL environment in 1.351 sec. Mocked recovery tests are not evidence of a live prolonged outage. Actual recent refresh did not need annual catch-up. Keep that distinction in interviews.

## 24. Actual 30% results

Plan for `--through 2026-12-02`: no annual catch-up required, NVD modified and KEV checks planned, EPSS 2 Dec planned. First execution skipped unchanged NVD and KEV, loaded 416,792 EPSS rows. Second execution planned no new EPSS dates; both checks skipped again. Final report remained unchanged, proving the observed replay does not duplicate observations.

| Metric | 20% checkpoint | 30% checkpoint |
|---|---:|---:|
| Unique NVD CVEs | 217,973 | 219,888 |
| KEV catalogue CVEs | 1,810 | 1,810 |
| EPSS daily observations | 1,656,375 | 2,073,167 |
| EPSS dates | 4 | 5 |
| CERT-In advisory-CVE links | 5 | 5 |
| NVD matched KEV | 758 | 765 |
| NVD matched latest EPSS | 212,337 | 213,113 |
| NVD matched CERT-In (reported) | 5 | 5 |
| KEV outside loaded NVD | 1,052 | 1,045 |
| CERT-In CVEs outside loaded NVD | 0 | 0 |
| Source rows/links sum | 1,876,163 | 2,294,870 |
| Automated tests | 13 | 19 |

EPSS snapshot breakdown: 2026-11-24 411,908; 2026-11-27 413,901; 2026-11-30 414,463; 2026-12-01 416,103; 2026-12-02 416,792. Sum 2,073,167. About 96.92% of loaded NVD CVEs match latest EPSS (213,113/219,888); about 42.27% of KEV catalogue matches loaded NVD (765/1,810). These are different denominators. Five linked CERT-In CVEs are matched; does not mean all Indian advisories are covered. The 30% checkpoint commit and tag were instructed but not confirmed in later terminal output. Verify local/remote before claiming published.

# Part VI — Revision, interviews and remaining gaps

## 25. Nitish's contribution, accurately stated

Nitish chose the India-first portfolio goal, agreed to pivot when source feasibility failed, configured WSL/VS Code/Python environment and Git, installed supplied scripts, executed real source ingestion, pasted terminal results, made local code edits, followed debugging and recovery steps, verified checksums, benchmarked memory, ran unit tests, pinned installed package versions, corrected ignore coverage and committed/pushed the 20% milestone. Much of the implementation and debugging strategy was assistant-generated. A fair description is that he built and validated the pipeline with AI-assisted coding; he must be able to reproduce and explain the important logic. He did not manually write every line from scratch. Do not claim AWS deployment or team/enterprise production use. No paid infrastructure has been verified at this stage.

## 26. Interview narrative (practice, not a script to memorize)

“I started CyberExposure to integrate public vulnerability intelligence, including India-specific CERT-In notes. My first ingestion source worked for the latest listing, but the next page returned a soft 404: HTTP 200 with a page-not-found body. I added content validation and diagnostics, and changed the source architecture so NVD became the historical backbone while CERT-In stayed an enrichment source. I integrated CISA KEV and FIRST EPSS through CVE identifiers. EPSS initially failed because real metadata contained a timezone-bearing timestamp rather than a simple date, so the parser was made compatible with both forms. The largest issue was loading the 2026 NVD JSON: the WSL kernel confirmed an OOM termination. We changed to disk-backed, checksum-verified streaming parsing and transactional writes. I ran the corrected feed and measured roughly 50 MiB peak RSS for a cached run of 101,343 records. The pipeline now uses digests and upserts to skip duplicate loads, tracks failures, and plans incremental refresh from persisted run history. My latest local report has 219,888 unique CVEs and more than two million dated EPSS observations, and all 19 automated tests pass. The current stage is a local ingestion and analytical foundation, not a finished cloud deployment.”

If asked which code you wrote versus used AI for, answer precisely. Then demonstrate the logic by changing a test fixture, explaining the error or writing an equivalent small upsert/SQL join yourself.

## 27. Questions you should be able to answer without reading code

| Question | Short answer / concept |
|---|---|
| Why use CVE as join key? | Shared standardized ID across independent sources. |
| Why not use CERT-In as the entire historical backbone? | Public pagination returned a soft 404; source independence protects reliability. |
| Why keep raw HTML/JSON/gzip? | Reprocessing, auditing, input provenance and debugging; avoid repeatedly hitting upstream. |
| Why save a hash? | Content identity and integrity; not encryption or proof of truth. |
| Why not load whole JSON? | Decompressed bytes and Python objects consume RAM; incremental parsing reduces peak footprint. |
| How do you know it was OOM? | Kernel logs explicitly identify Python PID and memory exhaustion. |
| Difference between manifest and run log? | Manifest marks a successfully applied content version; run log tracks each attempt and status. |
| Difference between skip and failure? | Skip means a valid check found unchanged/already applied input; failure means intended processing not completed. |
| What prevents duplicate CVEs? | Primary key plus upsert, manifest skip, and intra-feed duplicate checks. |
| What prevents stale overwrite? | Upsert compares incoming modified timestamp to stored one. |
| What happens if a row fails validation mid-load? | Transaction rollback prevents partial rows/manifest for that source load. |
| How is EPSS historical data modeled? | Composite key (CVE, score_date), one row per vulnerability per date. |
| Why LEFT JOIN? | Preserve loaded NVD rows even if KEV, EPSS, CERT-In enrichment is absent. |
| What is a bridge table? | CERT-In advisory-CVE mapping represents many-to-many relationships. |
| How does watermark work? | Latest successful/unchanged modified-feed check determines catch-up plan. |
| What if pipeline was down 10 days? | Controller plans annual catch-up for configured scope, then modified feed if annual loads succeed. This branch has unit-test evidence only. |
| Why stop EPSS on first failed day? | Avoid advancing latest-date state beyond a failed partition. |
| Does 2.29 million mean unique vulnerabilities? | No, sum of source rows and links; unique CVEs 219,888. |
| Is risk score company-specific? | No, no asset inventory; priority buckets are review heuristics. |
| Is SQLite a cloud data warehouse? | No; it is a local embedded SQL database used for this MVP. |
| Why are no raw data files on GitHub? | Generated, large and potentially restricted redistribution; source code and reproducible ingestion belong in Git. |
| What does test failure isolation mean? | One source's normal exception is recorded without preventing other independent source jobs. SIGKILL requires recovery. |

## 28. Practical exercises before the interview

1. Explain one small NVD fixture without looking: identify CVE, modified timestamp, score, metadata hash and row tuple.
2. Write a five-row sample SQLite table and practice an upsert that refuses an older modified timestamp. This is an isolated exercise, not production data.
3. Write `SELECT COUNT(*)`, `LEFT JOIN`, `GROUP BY` and `COUNT(DISTINCT ...)` on test tables; explain why 2,073,167 EPSS rows are valid, not duplicates.
4. Deliberately fail an isolated test by changing the expected date or hash and understand the assertion. Restore only your test exercise, not the benchmarked production source.
5. Draw the refresh flow from memory, including stale watermark, annual fallback, independent KEV and failed EPSS date. Explain the limitations.
6. Read Git history (`git --no-pager log --oneline -5`) and explain exactly what you committed. Run `git status --short` to see unsaved source changes.

## 29. What is not done yet

- Cloud: AWS S3, IAM configuration, budget/security verification, Snowflake integration, dbt, Airflow and dashboard remain pending. No claim that they are deployed.
- Coverage: CERT-In historical pagination remains broken for tested URL; only five links in local warehouse. No automatic CERT-In refresh, older EPSS gaps not filled by default, NVD annual catch-up starts in 2023. Full catalogue completeness not established.
- Reliability: source-specific download retry policies not uniformly implemented in flagship; custom JSON parser has bounded test coverage; no global concurrency lock, leases, distributed orchestration, true source-event watermark or fully automated downtime recovery. Some validations are incomplete; refer to script caveats above.
- Risk model: no asset inventory, no patch status, no validated quantitative organization risk score. No real customer or production usage evidence.
- Publication: 30% functionality verified locally and main push to `2e5e357` confirmed by owner terminal. Exact latest local src bytes and remote tag remain unverified. The visible old VS Code screenshot shows initial listing extraction and untracked indicators, not latest checkpoint state. Open the actual project in WSL (`cd ~/CyberExposure; code .`), refresh Explorer/reload window, inspect `ls flagship/`, `git status --short`, `git --no-pager log --oneline -5`. To publish 30% stage only verified refresh source, tests and updated docs, review staged diff, commit, push and verify remote. A locally executed script does not update remote GitHub automatically.

## 30. Roadmap from 30% onward

40% S3 data lake (private bucket, restricted IAM, source partitions and verified transfer); 50% Snowflake loading; 60% dimensional model and analytics; 70% dbt transformations and tests; 80% Airflow orchestration; 90% dashboard; 100% end-to-end validation, reproducibility and documentation. These are milestones, not guaranteed completion. Do not list unimplemented tools as project accomplishments.

Final takeaway: the project's differentiation is not a long tool list. It is the demonstrated engineering cycle: verify sources, preserve data, diagnose actual failure, change design, test, measure, reconcile, document, and repeat. The remaining work is to connect these proven local pieces to a reproducible cloud workflow while keeping the original Indian vulnerability context visible and honest.
