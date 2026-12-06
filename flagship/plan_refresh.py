"""Show what the existing refresh planner would request from public sources."""
import argparse
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

from lake import FLAGSHIP, REPO, read_sqlite
from refresh import refresh_plan


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-root", type=Path, default=REPO)
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    with read_sqlite(args.repo_root / FLAGSHIP / "warehouse.sqlite3") as db:
        years, days, last, more = refresh_plan(db, now, now.date() - timedelta(days=1))
    print(json.dumps({
        "annual_nvd": years, "modified_nvd": True, "kev": True,
        "epss_dates": days, "epss_dates_remaining": more,
        "last_modified_check": last,
    }, indent=2))


if __name__ == "__main__":
    main()
