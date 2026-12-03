"""Refresh the local warehouse and recover gaps in the configured NVD scope."""
import argparse
import logging
from datetime import date, datetime, timedelta, timezone

from pipeline import DATA, connect, load_nvd, load_kev, load_epss, run_job, report

MAX_GAP = timedelta(days=7)
FIRST_YEAR = 2023
MAX_EPSS_DAYS = 7


def refresh_plan(db, now, through):
    if through >= now.date():
        raise ValueError('EPSS cutoff must be before today (UTC)')
    last = db.execute("""SELECT MAX(started_at) FROM runs
        WHERE source='nvd' AND partition_id='modified'
        AND status IN ('SUCCESS','SKIPPED')""").fetchone()[0]
    last_check = datetime.fromisoformat(last) if last else None
    if last_check and (last_check.tzinfo is None or last_check > now):
        raise ValueError('Invalid NVD refresh watermark; check system clock')
    years = [str(year) for year in range(FIRST_YEAR, now.year + 1)]
    loaded = {row[0] for row in db.execute("SELECT DISTINCT partition_id FROM loads WHERE source='nvd'")}
    stale = last_check is None or now - last_check >= MAX_GAP
    annual = years if stale else [year for year in years if year not in loaded]
    latest = db.execute('SELECT MAX(score_date) FROM epss').fetchone()[0]
    start = date.fromisoformat(latest) + timedelta(days=1) if latest else through
    days = []
    while start <= through and len(days) < MAX_EPSS_DAYS:
        days.append(start.isoformat())
        start += timedelta(days=1)
    return annual, days, last, start <= through


def execute_refresh(db, annual, days):
    ok = True
    annual_ok = True
    for year in annual:
        success = run_job(db, 'nvd', year, lambda: load_nvd(db, DATA, year))
        annual_ok = annual_ok and success
    if annual_ok:
        ok = run_job(db, 'nvd', 'modified', lambda: load_nvd(db, DATA, 'modified'))
    else:
        print('NVD modified refresh deferred: annual catch-up incomplete')
        ok = False
    kev_ok = run_job(db, 'kev', 'current', lambda: load_kev(db, DATA))
    ok = ok and kev_ok
    for day in days:
        if not run_job(db, 'epss', day, lambda: load_epss(db, DATA, day)):
            ok = False
            print('EPSS refresh stopped at failed date; retry on next run')
            break
    return ok


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', action='store_true', help='Print planned work without downloading data')
    parser.add_argument('--through', type=date.fromisoformat, help='EPSS cutoff date (UTC)')
    args = parser.parse_args()
    now = datetime.now(timezone.utc)
    through = args.through or now.date() - timedelta(days=1)
    logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(message)s')
    db = connect(DATA / 'warehouse.sqlite3')
    try:
        annual, days, last, more = refresh_plan(db, now, through)
        print('Last successful NVD modified check:', last or 'none')
        print('Annual catch-up:', ', '.join(annual) or 'not needed')
        print('NVD modified: planned')
        print('KEV: planned')
        print('EPSS:', ', '.join(days) or 'no new dates')
        if more:
            print('Additional EPSS dates remain after this batch')
        if args.plan:
            return 0
        success = execute_refresh(db, annual, days)
        report(db)
        return 0 if success else 1
    finally:
        db.close()


if __name__ == '__main__':
    raise SystemExit(main())
