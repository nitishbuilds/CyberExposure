"""Synchronize the existing SQLite operational store into local PostgreSQL."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import date, datetime, timezone
import json
import os
from pathlib import Path
import sqlite3

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from lake import FLAGSHIP, REPO, read_sqlite

LOCK = 2026120630


@dataclass(frozen=True)
class Source:
    columns: tuple[str, ...]
    key: tuple[str, ...]
    partition: str | None = None
    dates: tuple[str, ...] = ()
    timestamps: tuple[str, ...] = ()


SOURCES = {
    "nvd": Source(
        ("cve", "published", "modified", "status", "cvss", "cvss_version", "cvss_source", "cvss_type", "digest"),
        ("cve",),
        timestamps=("published", "modified"),
    ),
    "kev": Source(
        ("cve", "vendor", "product", "date_added", "due_date", "ransomware", "digest"),
        ("cve",), dates=("date_added", "due_date"),
    ),
    "epss": Source(
        ("cve", "score_date", "score", "percentile", "model", "digest"),
        ("cve", "score_date"), "score_date", dates=("score_date",),
    ),
    "certin": Source(
        ("advisory", "cve", "issue_date", "severity", "source_url", "digest"),
        ("advisory", "cve"), "advisory", dates=("issue_date",),
    ),
}


def connect_warehouse(role: str = "ce_ingest"):
    """Use the dedicated local Unix socket and the requested project role."""
    socket = Path(os.environ.get("CE_PG_SOCKET", REPO / "data/local/pg-socket"))
    if not socket.is_absolute():
        raise ValueError("CE_PG_SOCKET must be an absolute Unix socket directory")
    return psycopg.connect(
        host=str(socket), port=int(os.environ.get("CE_PG_PORT", "55432")),
        dbname=os.environ.get("CE_WAREHOUSE_DB", "cyberexposure_warehouse"),
        user=role, connect_timeout=5, application_name="cyberexposure",
    )


def lock(pg) -> None:
    if not pg.execute("SELECT pg_try_advisory_xact_lock(%s)", (LOCK,)).fetchone()[0]:
        raise RuntimeError("Another warehouse synchronization or reconciliation is active")
    pg.execute("SET LOCAL TIME ZONE 'UTC'")


def copy_rows(pg, target: sql.Identifier, columns: tuple[str, ...], rows, run_id: int) -> int:
    command = sql.SQL("COPY {} ({}) FROM STDIN").format(
        target, sql.SQL(", ").join(map(sql.Identifier, (*columns, "sync_id")))
    )
    count = 0
    with pg.cursor() as cursor, cursor.copy(command) as stream:
        for row in rows:
            stream.write_row((*row, run_id))
            count += 1
    return count


def sync_nvd(db, pg, run_id: int) -> tuple[int, int]:
    known = set(pg.execute("SELECT partition_id,digest FROM ce_ops.nvd_loads"))
    pending = [
        (partition, digest, loaded_at)
        for partition, digest, loaded_at in db.execute(
            "SELECT partition_id,digest,loaded_at FROM loads WHERE source='nvd'"
        )
        if (partition, digest) not in known
    ]
    if not pending:
        return 0, 0

    columns = SOURCES["nvd"].columns
    digests = sorted({digest for _, digest, _ in pending})
    rows = db.execute(
        f"SELECT {','.join(columns)} FROM nvd "
        "WHERE digest IN (SELECT value FROM json_each(?))",
        (json.dumps(digests),),
    )
    incoming = sql.Identifier(f"incoming_nvd_{run_id}")
    pg.execute(sql.SQL("CREATE TEMP TABLE {} (LIKE ce_stage.nvd) ON COMMIT DROP").format(incoming))
    count = copy_rows(pg, incoming, columns, rows, run_id)
    fields = sql.SQL(",").join(map(sql.Identifier, (*columns, "sync_id")))
    updates = sql.SQL(",").join(
        sql.SQL("{}=EXCLUDED.{}").format(sql.Identifier(name), sql.Identifier(name))
        for name in (*columns[1:], "sync_id")
    )
    pg.execute(
        sql.SQL(
            "INSERT INTO ce_stage.nvd ({columns}) SELECT {columns} FROM {incoming} "
            "ON CONFLICT (cve) DO UPDATE SET {updates}"
        ).format(columns=fields, incoming=incoming, updates=updates)
    )
    with pg.cursor() as cursor:
        cursor.executemany("INSERT INTO ce_ops.nvd_loads VALUES (%s,%s,%s)", pending)
    return count, len(pending)


def active_partitions(db, name: str, source: Source) -> dict[str, str]:
    partition = source.partition or "'current'"
    versions = {}
    # The SQLite schema has no partition-first index. Scan snapshot keys once per
    # source to handle replays of older digests as well as newly arrived partitions.
    for part, digest in db.execute(f"SELECT DISTINCT {partition},digest FROM {name}"):
        if part in versions:
            raise ValueError(f"SQLite {name} partition {part} contains mixed digests")
        versions[part] = digest
    return versions


def sync_snapshots(db, pg, source_name: str, source: Source, run_id: int) -> tuple[int, int]:
    current = active_partitions(db, source_name, source)
    applied = dict(pg.execute(
        "SELECT partition_id,digest FROM ce_ops.snapshot_state WHERE source=%s", (source_name,)
    ))
    changed = [part for part in sorted(current.keys() | applied.keys()) if current.get(part) != applied.get(part)]
    target = sql.Identifier("ce_stage", source_name)
    count = 0
    for part in changed:
        delete = sql.SQL("DELETE FROM {}").format(target)
        lookup = f"SELECT {','.join(source.columns)} FROM {source_name}"
        parameters = ()
        if source.partition:
            delete += sql.SQL(" WHERE {} = %s").format(sql.Identifier(source.partition))
            lookup += f" WHERE {source.partition} = ?"
            parameters = (part,)
        pg.execute(delete, parameters)
        if part in current:
            count += copy_rows(pg, target, source.columns, db.execute(lookup, parameters), run_id)
            pg.execute(
                "INSERT INTO ce_ops.snapshot_state VALUES (%s,%s,%s) "
                "ON CONFLICT (source,partition_id) DO UPDATE SET digest=EXCLUDED.digest",
                (source_name, part, current[part]),
            )
        else:
            pg.execute("DELETE FROM ce_ops.snapshot_state WHERE source=%s AND partition_id=%s", (source_name, part))
    return count, len(changed)


def sync(db, pg) -> dict:
    with pg.transaction():
        lock(pg)
        run_id = pg.execute("INSERT INTO ce_ops.sync_runs DEFAULT VALUES RETURNING id").fetchone()[0]
        results = {"nvd": sync_nvd(db, pg, run_id)}
        for name in ("kev", "epss", "certin"):
            results[name] = sync_snapshots(db, pg, name, SOURCES[name], run_id)
        copied = sum(count for count, _ in results.values())
        partitions = {
            name: {"rows_copied": count, "changed_partitions": changed}
            for name, (count, changed) in results.items()
        }
        pg.execute(
            "UPDATE ce_ops.sync_runs SET finished_at=clock_timestamp(), rows_copied=%s, partitions=%s WHERE id=%s",
            (copied, Jsonb(partitions), run_id),
        )
    return {"run_id": run_id, "rows_copied": copied, "sources": partitions}


def utc_timestamp(value: str) -> datetime:
    timestamp = datetime.fromisoformat(value)
    return timestamp if timestamp.tzinfo is not None else timestamp.replace(tzinfo=timezone.utc)


def certin_date(value: str) -> date:
    try:
        return date.fromisoformat(value)
    except ValueError:
        try:
            return datetime.strptime(value, "%B %d, %Y").date()
        except ValueError:
            return datetime.strptime(value, "%b %d, %Y").date()


def normalized_sqlite_rows(rows, source: Source):
    columns = source.columns
    parsers = tuple(
        (columns.index(field), certin_date if field == "issue_date" else date.fromisoformat)
        for field in source.dates
    ) + tuple((columns.index(field), utc_timestamp) for field in source.timestamps)
    for row in rows:
        value = list(row)
        for index, parse in parsers:
            if row[index] is not None:
                value[index] = parse(row[index])
        yield tuple(value)


def compare_rows(db, pg, name: str, source: Source) -> dict:
    """Merge two key-ordered streams and compare the replicated business fields."""
    sqlite_keys = ",".join(
        field if field in source.dates else f"{field} COLLATE BINARY" for field in source.key
    )
    items = db.execute(f"SELECT {','.join(source.columns)} FROM {name} ORDER BY {sqlite_keys}")
    pg_keys = sql.SQL(", ").join(
        sql.Identifier(field) if field in source.dates
        else sql.SQL('{} COLLATE "C"').format(sql.Identifier(field))
        for field in source.key
    )
    query = sql.SQL("SELECT {} FROM {} ORDER BY {}").format(
        sql.SQL(", ").join(map(sql.Identifier, source.columns)),
        sql.Identifier("ce_stage", name), pg_keys,
    )
    key_indexes = tuple(source.columns.index(field) for field in source.key)
    expected = iter(normalized_sqlite_rows(items, source))
    counts = {"missing_keys": 0, "unexpected_keys": 0, "field_mismatch_rows": 0}
    examples = []
    with pg.cursor(name=f"compare_{name}") as cursor:
        cursor.itersize = 2000
        cursor.execute(query)
        actual = iter(cursor)
        left, right = next(expected, None), next(actual, None)
        while left is not None or right is not None:
            left_key = tuple(left[index] for index in key_indexes) if left is not None else None
            right_key = tuple(right[index] for index in key_indexes) if right is not None else None
            fields = []
            if right_key is None or (left_key is not None and left_key < right_key):
                kind, key = "missing_keys", left_key
                left = next(expected, None)
            elif left_key is None or right_key < left_key:
                kind, key = "unexpected_keys", right_key
                right = next(actual, None)
            else:
                kind = "field_mismatch_rows" if left != right else None
                key = left_key
                if kind:
                    fields = [column for column, wanted, found in zip(source.columns, left, right) if wanted != found]
                left, right = next(expected, None), next(actual, None)
            if kind:
                counts[kind] += 1
                if len(examples) < 5:
                    examples.append({"kind": kind, "key": [str(value) for value in key], "fields": fields})
    return {**counts, "examples": examples}


def reconcile(db, pg, *, record=False, full=False) -> dict:
    results = {}
    with pg.transaction():
        lock(pg)
        checked_at = pg.execute("SELECT clock_timestamp()").fetchone()[0]
        for name, source in SOURCES.items():
            part = source.partition or "'all'"
            source_counts = {
                (value, digest): count
                for value, digest, count in db.execute(
                    f"SELECT {part},digest,COUNT(*) FROM {name} GROUP BY 1,2"
                )
            }
            target_part = (
                sql.SQL("CAST({} AS text)").format(sql.Identifier(source.partition))
                if source.partition else sql.Literal("all")
            )
            query = sql.SQL("SELECT {},digest,COUNT(*) FROM {} GROUP BY 1,2").format(
                target_part, sql.Identifier("ce_stage", name)
            )
            target_counts = {(value, digest): count for value, digest, count in pg.execute(query)}
            discrepancies = [
                {"partition": key[0], "digest": key[1], "sqlite": source_counts.get(key, 0),
                 "postgres": target_counts.get(key, 0)}
                for key in sorted(source_counts.keys() | target_counts.keys())
                if source_counts.get(key) != target_counts.get(key)
            ]
            src_total, target_total = sum(source_counts.values()), sum(target_counts.values())
            results[name] = {
                "sqlite_rows": src_total, "warehouse_rows": target_total, "differing_groups": discrepancies
            }
            if full:
                results[name]["row_comparison"] = compare_rows(db, pg, name, source)
            if record:
                pg.execute(
                    "INSERT INTO ce_ops.reconciliation VALUES (%s,%s,%s,%s,%s)",
                    (checked_at, name, src_total, target_total, len(discrepancies)),
                )
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("sync", "reconcile"))
    parser.add_argument("--sqlite", type=Path, default=REPO / FLAGSHIP / "warehouse.sqlite3")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true", help="Persist grouped counts for operational reporting")
    mode.add_argument("--full", action="store_true", help="Also compare every replicated key and field")
    args = parser.parse_args()
    if (args.record or args.full) and args.action != "reconcile":
        parser.error("--record and --full require reconcile")
    try:
        with connect_warehouse() as pg, read_sqlite(args.sqlite) as db:
            if args.action == "sync":
                print(json.dumps(sync(db, pg), indent=2))
                return 0
            reconciliation = reconcile(db, pg, record=args.record, full=args.full)
            print(json.dumps(reconciliation, indent=2))
            return int(any(
                item["differing_groups"]
                or any(item.get("row_comparison", {}).get(field, 0) for field in (
                    "missing_keys", "unexpected_keys", "field_mismatch_rows"
                ))
                for item in reconciliation.values()
            ))
    except (OSError, RuntimeError, ValueError, sqlite3.Error, psycopg.Error) as error:
        parser.exit(2, f"Warehouse {args.action} failed: {error}\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
