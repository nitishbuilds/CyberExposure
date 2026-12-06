"""Process existing local intelligence or an explicitly approved source refresh."""
from datetime import datetime, timedelta, timezone
import logging
import os
from pathlib import Path
import subprocess

from airflow.sdk import dag, task

REPO = Path(__file__).resolve().parents[2]
LOGGER = logging.getLogger(__name__)


def run(*arguments: str | Path, timeout: int = 300) -> None:
    subprocess.run(
        [str(argument) for argument in arguments],
        cwd=REPO,
        check=True,
        timeout=timeout,
    )


def data_repo() -> Path:
    return Path(os.environ.get("CE_DATA_REPO", REPO)).resolve()


def ingestion_python() -> Path:
    return Path(os.environ.get("CE_INGESTION_PYTHON", REPO / ".venv/bin/python"))


def analytics_binary(name: str) -> Path:
    return Path(os.environ.get("CE_ANALYTICS_BIN", REPO / "data/local/analytics-venv/bin")) / name


def run_dbt(*arguments: str) -> None:
    run(analytics_binary("dbt"), "--no-use-colors", *arguments,
        "--project-dir", REPO / "analytics", "--profiles-dir", REPO / "analytics")


@dag(
    dag_id="cyberexposure_local",
    start_date=datetime(2026, 12, 6, tzinfo=timezone.utc),
    schedule=None,
    catchup=False,
    max_active_runs=1,
    max_active_tasks=1,
    default_args={
        "retries": 1,
        "retry_delay": timedelta(minutes=1),
        "execution_timeout": timedelta(minutes=6),
    },
    tags=["cyberexposure", "local"],
)
def cyberexposure_local():
    @task
    def plan_refresh():
        run(ingestion_python(), "-B", REPO / "flagship/plan_refresh.py", "--repo-root", data_repo())

    @task(retries=0, execution_timeout=timedelta(minutes=31))
    def refresh_sources():
        if os.environ.get("CE_APPROVED_LIVE_REFRESH") != "1":
            LOGGER.info("Using existing data. Source refresh requires separate authorization.")
            return
        if data_repo() != REPO:
            raise ValueError("Live refresh requires the primary project data directory.")
        lock = REPO / "data/flagship/refresh.lock"
        run("flock", "-n", lock, ingestion_python(), "-B", REPO / "flagship/refresh.py", timeout=1800)

    @task
    def validate_lake():
        run(ingestion_python(), "-B", REPO / "flagship/lake.py", "record",
            "--repo-root", data_repo(), "--summary")

    @task
    def sync_warehouse():
        run(analytics_binary("python"), "-B", REPO / "flagship/warehouse_sync.py", "sync",
            "--sqlite", data_repo() / "data/flagship/warehouse.sqlite3")

    @task
    def build_models():
        run_dbt("build")

    @task
    def validate_freshness():
        run_dbt("source", "freshness", "--select", "source:ce_ops.sync_runs")

    @task
    def reconcile():
        run(analytics_binary("python"), "-B", REPO / "flagship/warehouse_sync.py", "reconcile",
            "--sqlite", data_repo() / "data/flagship/warehouse.sqlite3", "--record")

    plan_refresh() >> refresh_sources() >> validate_lake() >> sync_warehouse() >> build_models() >> validate_freshness() >> reconcile()


cyberexposure_local()
