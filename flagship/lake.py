"""Inventory existing local raw files and verify their lineage without fetching data."""

from __future__ import annotations

import argparse
from collections import defaultdict
from contextlib import contextmanager
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import tempfile
import zlib
from urllib.parse import parse_qs, urlsplit

REPO = Path(__file__).resolve().parents[1]
FLAGSHIP = Path("data/flagship")
CERTIN = Path("data/raw/certin")
INVENTORY = FLAGSHIP / "lake/inventory.json"
SUFFIXES = {"nvd": ".json.gz", "kev": ".json", "epss": ".csv.gz"}
SHA256 = re.compile(r"[0-9a-f]{64}")
CHUNK = 1024 * 1024
MAX_NVD_PAYLOAD = 650_000_000
MAX_CERTIN_SIDECAR = 4 * CHUNK


@contextmanager
def read_sqlite(path: Path):
    """Open a consistent read transaction without initializing the database."""
    if path.is_symlink() or not path.is_file():
        raise ValueError("Expected a regular SQLite database")
    with path.open("rb") as stream:
        header = stream.read(20)
    if header[18:20] == b"\x02\x02" and not all(
        path.with_name(path.name + suffix).is_file() for suffix in ("-wal", "-shm")
    ):
        raise ValueError("WAL and shared-memory files must already exist for read-only access")
    db = sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        db.execute("PRAGMA query_only = ON")
        db.execute("BEGIN")
        yield db
    finally:
        db.close()


def safe_path(repo: Path, relative: Path, base: Path) -> Path:
    if relative.is_absolute() or ".." in relative.parts or not relative.is_relative_to(base):
        raise ValueError("Path is outside its raw storage directory")
    path = repo
    for part in relative.parts:
        path = path / part
        if path.is_symlink():
            raise ValueError("Symlinks are not accepted in raw storage")
    return path


def digest_value(value) -> str:
    if not isinstance(value, str) or not SHA256.fullmatch(value):
        raise ValueError("Invalid SHA-256")
    return value


def hash_stream(stream, limit: int | None = None) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(CHUNK):
        size += len(chunk)
        if limit is not None and size > limit:
            raise ValueError("Decompressed content exceeds the configured size limit")
        digest.update(chunk)
    return digest.hexdigest(), size


def physical_object(path: Path, source: str) -> dict:
    with path.open("rb") as stream:
        stored_hash, size = hash_stream(stream)
    info = {"source": source, "stored_sha256": stored_hash, "stored_bytes": size}
    if source == "nvd":
        with gzip.open(path, "rb") as stream:
            payload_hash, payload_size = hash_stream(stream, MAX_NVD_PAYLOAD)
        info.update(payload_sha256=payload_hash, payload_bytes=payload_size)
    return info


def manifest_snapshots(db) -> tuple[list[dict], set[tuple[str, str]]]:
    snapshots = []
    for source, partition, digest, url, loaded_at, rows in db.execute(
        "SELECT source,partition_id,digest,source_url,loaded_at,rows_loaded FROM loads "
        "ORDER BY source,partition_id,digest"
    ):
        if source not in SUFFIXES:
            raise ValueError("Unsupported source in SQLite load manifest")
        digest_value(digest)
        path = FLAGSHIP / "raw" / source / (digest + SUFFIXES[source])
        snapshots.append({
            "source": source, "partition": partition, "path": path.as_posix(),
            "source_url": url, "loaded_at": loaded_at, "rows_loaded": rows,
            "digest": digest, "digest_domain": "decompressed" if source == "nvd" else "stored",
            "lineage": "committed_load", "provenance": "sqlite_load",
        })
    links = {
        (advisory, digest_value(digest))
        for advisory, digest in db.execute("SELECT DISTINCT advisory,digest FROM certin")
    }
    return snapshots, links


def certin_snapshot(repo: Path, relative: Path, committed: set[tuple[str, str]]) -> dict:
    path = safe_path(repo, relative, CERTIN)
    with path.open("rb") as stream:
        contents = stream.read(MAX_CERTIN_SIDECAR + 1)
    if len(contents) > MAX_CERTIN_SIDECAR:
        raise ValueError("CERT-In sidecar exceeds the configured size limit")
    payload = json.loads(contents)
    if relative.name.startswith("index_"):
        if not isinstance(payload, list) or not payload:
            raise ValueError("Invalid CERT-In index")
        fields = ("listing_raw_path", "listing_sha256", "listing_url")
        raw, digest, url = (payload[0].get(key) for key in fields)
        if any([item.get(key) for key in fields] != [raw, digest, url] for item in payload):
            raise ValueError("Inconsistent CERT-In listing provenance")
        legacy = (raw, digest, url) == (None, None, None)
        if legacy:
            filename = relative.name.removeprefix("index_").removesuffix(".json")
            raw = (CERTIN / f"listing_{filename}.html").as_posix()
        years = parse_qs(urlsplit(url or "").query).get("year", [])
        year = years[0] if len(years) == 1 and re.fullmatch(r"\d{4}", years[0]) else "unknown"
        partition = f"listing/{year}"
        loaded = False
        captured_at = payload[0].get("ingested_at")
    else:
        payload = dict(payload)
        advisory = payload["advisory_id"]
        if advisory != relative.parent.name or not re.fullmatch(r"CIVN-\d{4}-\d+", advisory):
            raise ValueError("CERT-In advisory and directory disagree")
        raw, digest, url = (payload.get(key) for key in ("raw_html_path", "raw_sha256", "source_url"))
        legacy = raw is None and digest is None
        if legacy:
            raw = relative.with_suffix(".html").as_posix()
        partition = f"advisory/{advisory}"
        loaded = (advisory, digest) in committed
        captured_at = payload.get("ingested_at")
    raw_path = Path(raw)
    safe_path(repo, raw_path, CERTIN)
    if raw_path.suffix != ".html":
        raise ValueError("CERT-In sidecar must reference HTML")
    return {
        "source": "certin", "partition": partition, "path": raw_path.as_posix(),
        "capture": relative.as_posix(), "source_url": url, "captured_at": captured_at,
        "digest": None if legacy else digest_value(digest), "digest_domain": "stored",
        "lineage": "matches_current_advisory_digest" if loaded else "capture",
        "provenance": "legacy_filename" if legacy else "certin_metadata",
    }


def raise_scan_error(error: OSError) -> None:
    raise error


def scan(repo: Path, base: Path, source: str, issues: list[dict]):
    safe_path(repo, base, base)
    root = repo / base
    if not root.exists():
        return
    for folder, directories, files in root.walk(on_error=raise_scan_error):
        directories.sort()
        for name in sorted(files):
            path = folder / name
            relative = path.relative_to(repo).as_posix()
            if path.is_symlink() or not path.is_file():
                issues.append({"kind": "unsafe", "path": relative})
            elif name.endswith((".part", ".tmp")) or re.fullmatch(r"tmp[a-z0-9_]+", name):
                issues.append({"kind": "incomplete", "path": relative})
            else:
                yield relative, source


def verify_object(
    repo: Path, relative: str, source: str, prior: dict, expectations: list[dict],
) -> dict:
    base = CERTIN if source == "certin" else FLAGSHIP / "raw" / source
    path = safe_path(repo, Path(relative), base)
    info = physical_object(path, source)
    if prior and info != prior:
        raise ValueError("File differs from its recorded stored-byte or payload checksum/size")
    for snapshot in expectations:
        field = "payload_sha256" if snapshot["digest_domain"] == "decompressed" else "stored_sha256"
        if snapshot["digest"] is not None and info[field] != snapshot["digest"]:
            raise ValueError(f"{field} differs from the source digest")
    if source in SUFFIXES:
        suffix = SUFFIXES[source]
        field = "payload_sha256" if source == "nvd" else "stored_sha256"
        if not path.name.endswith(suffix) or path.name.removesuffix(suffix) != info[field]:
            raise ValueError("File content does not match its digest-addressed filename")
    elif path.parent == repo / CERTIN / "objects" and path.name != info["stored_sha256"] + ".html":
        raise ValueError("CERT-In HTML does not match its digest-addressed filename")
    return info


def load_inventory(path: Path) -> dict:
    if not path.exists():
        return {}
    manifest = json.loads(path.read_text(encoding="utf-8"))
    if manifest.get("version") != 1 or not isinstance(manifest.get("objects"), dict):
        raise ValueError("Unsupported lake inventory format")
    return manifest["objects"]


def scan_roots(repo: Path, issues: list[dict]) -> dict[str, str]:
    candidates = {}
    for source in SUFFIXES:
        candidates.update(scan(repo, FLAGSHIP / "raw" / source, source, issues))
    candidates.update(scan(repo, CERTIN, "certin", issues))
    folder = safe_path(repo, INVENTORY.parent, FLAGSHIP)
    for path in sorted(folder.glob("inventory.*.part")):
        issues.append({"kind": "incomplete", "path": path.relative_to(repo).as_posix()})
    return candidates


def inventory(repo: Path) -> tuple[dict, list[dict]]:
    repo = repo.resolve()
    previous = load_inventory(safe_path(repo, INVENTORY, FLAGSHIP))
    with read_sqlite(safe_path(repo, FLAGSHIP / "warehouse.sqlite3", FLAGSHIP)) as db:
        snapshots, committed_certin = manifest_snapshots(db)

    issues = []
    candidates = scan_roots(repo, issues)
    captured = set()
    for relative, source in tuple(candidates.items()):
        path = Path(relative)
        if source != "certin" or path.suffix != ".json":
            continue
        try:
            snapshot = certin_snapshot(repo, path, committed_certin)
        except (KeyError, ValueError, TypeError, AttributeError, OSError):
            issues.append({"kind": "invalid_capture", "path": relative})
            continue
        snapshots.append(snapshot)
        if snapshot["lineage"] == "matches_current_advisory_digest":
            captured.add((snapshot["partition"].split("/", 1)[1], snapshot["digest"]))
    for advisory, digest in sorted(committed_certin - captured):
        issues.append({"kind": "missing_capture", "advisory": advisory, "digest": digest})

    expected = defaultdict(list)
    linked = set()
    for snapshot in snapshots:
        expected[snapshot["path"]].append(snapshot)
        linked.add(snapshot["path"])
        if "capture" in snapshot:
            linked.add(snapshot["capture"])

    problem_paths = {issue["path"] for issue in issues if issue["kind"] == "unsafe"}
    for relative in sorted(set(expected) | set(previous)):
        if relative not in candidates and relative not in problem_paths:
            issues.append({"kind": "missing", "path": relative})

    objects = {}
    by_checksum = defaultdict(list)
    storage = defaultdict(lambda: {"files": 0, "physical_bytes": 0})
    for relative, source in sorted(candidates.items()):
        try:
            size = (repo / relative).stat().st_size
            storage[source]["files"] += 1
            storage[source]["physical_bytes"] += size
            info = verify_object(repo, relative, source, previous.get(relative, {}), expected[relative])
        except (OSError, EOFError, ValueError, zlib.error) as error:
            issues.append({"kind": "corrupt", "path": relative, "detail": str(error)})
            continue
        objects[relative] = info
        by_checksum[info["stored_sha256"]].append(relative)
        if relative not in linked:
            issues.append({"kind": "unlinked", "path": relative})

    result = {
        "version": 1, "snapshots": snapshots, "objects": objects,
        "storage": dict(storage),
        "duplicates": [
            {"stored_sha256": digest, "paths": paths}
            for digest, paths in sorted(by_checksum.items()) if len(paths) > 1
        ],
    }
    return result, issues


def publish_inventory(path: Path, manifest: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent, prefix="inventory.", suffix=".part", delete=False
        ) as stream:
            temporary = Path(stream.name)
            json.dump(manifest, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        temporary.replace(path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("inspect", "record"))
    parser.add_argument("--repo-root", type=Path, default=REPO)
    parser.add_argument("--summary", action="store_true")
    args = parser.parse_args()
    try:
        manifest, issues = inventory(args.repo_root)
        blocked = any(issue["kind"] not in {"incomplete", "unlinked"} for issue in issues)
        if args.action == "record" and not blocked:
            path = safe_path(args.repo_root.resolve(), INVENTORY, FLAGSHIP)
            publish_inventory(path, manifest)
    except (OSError, ValueError, sqlite3.Error) as error:
        parser.exit(2, f"Lake reconciliation failed: {error}\n")
    if args.summary:
        manifest = {
            "snapshots": len(manifest["snapshots"]), "storage": manifest["storage"],
            "duplicates": len(manifest["duplicates"]),
        }
    print(json.dumps({**manifest, "issues": issues}, indent=2, sort_keys=True))
    return int(blocked)


if __name__ == "__main__":
    raise SystemExit(main())
