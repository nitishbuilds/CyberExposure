"""CyberExposure: local vulnerability intelligence ingestion and reconciliation."""
import argparse
import csv
import gzip
import hashlib
import json
import logging
import re
import sqlite3
import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data' / 'flagship'
CVE = re.compile(r'CVE-\d{4}-\d{4,}\Z')
NVD = 'https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-'
KEV = 'https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json'
EPSS = 'https://epss.empiricalsecurity.com/epss_scores-'
LOG = logging.getLogger('cyberexposure')
SCHEMA = '''
CREATE TABLE IF NOT EXISTS loads(source TEXT, partition_id TEXT, digest TEXT,
    source_url TEXT NOT NULL, loaded_at TEXT NOT NULL, rows_loaded INTEGER NOT NULL,
    PRIMARY KEY(source, partition_id, digest));
CREATE TABLE IF NOT EXISTS runs(id INTEGER PRIMARY KEY, source TEXT, partition_id TEXT,
    started_at TEXT, finished_at TEXT, status TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS nvd(cve TEXT PRIMARY KEY, published TEXT NOT NULL,
    modified TEXT NOT NULL, status TEXT, cvss REAL, cvss_version TEXT,
    cvss_source TEXT, cvss_type TEXT, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS kev(cve TEXT PRIMARY KEY, vendor TEXT, product TEXT,
    date_added TEXT, due_date TEXT, ransomware TEXT, digest TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS epss(cve TEXT, score_date TEXT, score REAL NOT NULL CHECK(score BETWEEN 0 AND 1),
    percentile REAL NOT NULL CHECK(percentile BETWEEN 0 AND 1), model TEXT, digest TEXT NOT NULL,
    PRIMARY KEY(cve, score_date));
CREATE TABLE IF NOT EXISTS certin(advisory TEXT, cve TEXT, issue_date TEXT, severity TEXT,
    source_url TEXT, digest TEXT NOT NULL, PRIMARY KEY(advisory,cve));
CREATE VIEW IF NOT EXISTS risk_signals AS
WITH latest AS (SELECT * FROM epss WHERE score_date=(SELECT MAX(score_date) FROM epss)),
india AS (SELECT cve, COUNT(*) AS advisory_count FROM certin GROUP BY cve)
SELECT n.cve,n.published,n.modified,n.status,n.cvss,n.cvss_version,
       k.vendor,k.product,k.date_added,k.due_date,k.ransomware,
       CASE WHEN k.cve IS NULL THEN 0 ELSE 1 END AS in_kev,
       e.score_date,e.score AS epss,e.percentile,
       COALESCE(i.advisory_count,0) AS certin_advisory_count,
       CASE WHEN n.status='Rejected' THEN 'REJECTED'
            WHEN k.cve IS NOT NULL THEN 'KEV_LISTED'
            WHEN e.score>=0.5 THEN 'EPSS_GE_0_5'
            WHEN n.cvss>=9 THEN 'CVSS_GE_9'
            ELSE 'OTHER_OR_UNKNOWN' END AS review_bucket
FROM nvd n LEFT JOIN kev k USING(cve) LEFT JOIN latest e USING(cve)
LEFT JOIN india i USING(cve);
'''

def now():
    return datetime.now(timezone.utc).isoformat()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check_cve(value):
    if not isinstance(value,str) or not CVE.fullmatch(value):
        raise ValueError(f'Invalid CVE: {value!r}')
    return value


def connect(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(path, timeout=30)
    db.executescript(SCHEMA)
    return db


def download(url, limit=350_000_000):
    # Bounded download; no automatic retries or access-control bypass.
    LOG.info('GET %s', url)
    with requests.get(url, timeout=(15,90), stream=True,
                      headers={'User-Agent':'CyberExposure-educational/1.0'}) as response:
        response.raise_for_status()
        parts, size = [], 0
        for chunk in response.iter_content(1024*1024):
            size += len(chunk)
            if size > limit:
                raise ValueError('Download exceeds configured size limit')
            parts.append(chunk)
        return b''.join(parts)


def raw_store(data, root, source, digest, suffix):
    folder = root / 'raw' / source
    folder.mkdir(parents=True, exist_ok=True)
    target = folder / (digest + suffix)
    if target.exists():
        if sha(target.read_bytes()) != sha(data):
            raise ValueError(f'Existing raw file corrupted: {target}')
        return target
    temp = None
    try:
        with tempfile.NamedTemporaryFile(dir=folder, suffix='.part', delete=False) as f:
            temp = Path(f.name)
            f.write(data)
        temp.replace(target)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)
    return target


def already(db, source, partition, digest):
    return db.execute('SELECT 1 FROM loads WHERE source=? AND partition_id=? AND digest=?',
                      (source,partition,digest)).fetchone() is not None


def manifest(db, source, partition, digest, url, count):
    db.execute('INSERT INTO loads VALUES(?,?,?,?,?,?)', (source,partition,digest,url,now(),count))


def metric(cve):
    metrics = cve.get('metrics') or {}
    for key in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
        values = sorted(metrics.get(key,[]), key=lambda v:(v.get('type')!='Primary', v.get('source')!='nvd@nist.gov',v.get('source','')))
        for item in values:
            d = item.get('cvssData',{})
            if d.get('baseScore') is not None:
                score = float(d['baseScore'])
                if not 0 <= score <= 10:
                    raise ValueError('CVSS outside valid range')
                return score,d.get('version'),item.get('source'),item.get('type')
    return None,None,None,None


def nvd_rows(payload, digest):
    entries = payload['vulnerabilities']
    if not isinstance(entries,list) or not entries:
        raise ValueError('Empty NVD payload')
    if 'totalResults' in payload and payload['totalResults'] != len(entries):
        raise ValueError('NVD feed count mismatch')
    seen = set()
    for item in entries:
        c = item['cve']
        ident = check_cve(c['id'])
        if ident in seen:
            raise ValueError('Duplicate CVE in NVD feed')
        seen.add(ident)
        published,modified = c['published'],c['lastModified']
        datetime.fromisoformat(published.replace('Z','+00:00'))
        datetime.fromisoformat(modified.replace('Z','+00:00'))
        yield (ident,published,modified,c.get('vulnStatus'),*metric(c),digest)


class JsonStream:
    """Read one JSON value at a time; bound individual values, not feed size."""
    def __init__(self, stream):
        self.stream = stream
        self.buffer = ''
        self.eof = False
        self.decoder = json.JSONDecoder()

    def fill(self):
        chunk = self.stream.read(65536)
        if not chunk:
            self.eof = True
        self.buffer += chunk

    def peek(self):
        while True:
            self.buffer = self.buffer.lstrip()
            if self.buffer or self.eof:
                return self.buffer[:1]
            self.fill()

    def take(self, token):
        if self.peek() != token:
            raise ValueError(f'Expected JSON token {token!r}')
        self.buffer = self.buffer[1:]

    def value(self):
        self.peek()
        while True:
            try:
                value, end = self.decoder.raw_decode(self.buffer)
            except json.JSONDecodeError:
                if self.eof:
                    raise
            else:
                # A scalar at a chunk boundary may not yet be complete.
                if end < len(self.buffer) or self.eof:
                    self.buffer = self.buffer[end:]
                    return value
            if len(self.buffer) >= 16_000_000:
                raise ValueError('Individual JSON value exceeds configured limit')
            self.fill()


def stream_nvd_rows(path, digest):
    """Yield one validated CVE row at a time from the gzip JSON feed."""
    with gzip.open(path, 'rt', encoding='utf-8-sig') as stream:
        reader = JsonStream(stream)
        reader.take('{')
        seen_keys, seen_ids = set(), set()
        expected, count = None, 0
        if reader.peek() != '}':
            while True:
                key = reader.value()
                if not isinstance(key, str) or key in seen_keys:
                    raise ValueError('Invalid or duplicate NVD JSON key')
                seen_keys.add(key)
                reader.take(':')
                if key == 'vulnerabilities':
                    reader.take('[')
                    if reader.peek() != ']':
                        while True:
                            entry = reader.value()
                            row = next(nvd_rows({'vulnerabilities': [entry]}, digest))
                            if row[0] in seen_ids:
                                raise ValueError('Duplicate CVE in NVD feed')
                            seen_ids.add(row[0]); count += 1
                            yield row
                            if reader.peek() != ',': break
                            reader.take(',')
                    reader.take(']')
                else:
                    value = reader.value()
                    if key == 'totalResults':
                        if type(value) is not int: raise ValueError('Invalid NVD totalResults')
                        expected = value
                if reader.peek() != ',': break
                reader.take(',')
        reader.take('}')
        if reader.peek(): raise ValueError('Trailing JSON data')
        if not count or (expected is not None and expected != count):
            raise ValueError('Empty NVD feed or count mismatch')


def verify_nvd_file(path, info, digest):
    hasher, size = hashlib.sha256(), 0
    expected = int(info['size'])
    if not 0 < expected <= 650_000_000:
        raise ValueError('NVD size exceeds configured limit')
    with gzip.open(path, 'rb') as stream:
        while chunk := stream.read(1024*1024):
            size += len(chunk)
            if size > expected: raise ValueError('NVD uncompressed size mismatch')
            hasher.update(chunk)
    if size != expected or hasher.hexdigest() != digest:
        raise ValueError('NVD uncompressed size or checksum mismatch')


def download_nvd_file(url, path, get):
    if get is not download:  # dependency injection for synthetic tests
        path.write_bytes(get(url))
        return
    LOG.info('GET %s', url)
    with requests.get(url, timeout=(15,90), stream=True,
                      headers={'User-Agent':'CyberExposure-educational/1.0'}) as response:
        response.raise_for_status()
        size = 0
        with path.open('wb') as f:
            for chunk in response.iter_content(1024*1024):
                size += len(chunk)
                if size > 350_000_000: raise ValueError('Download exceeds configured limit')
                f.write(chunk)


def load_nvd(db, root, partition, get=download):
    url = NVD+partition+'.json.gz'
    meta = get(NVD+partition+'.meta').decode('utf-8-sig')
    info = dict(line.split(':',1) for line in meta.splitlines() if ':' in line)
    digest = info['sha256'].strip().lower()
    if not re.fullmatch(r'[0-9a-f]{64}',digest):
        raise ValueError('Invalid NVD metadata checksum')
    if already(db,'nvd',partition,digest):
        return 'SKIPPED unchanged feed'
    folder = root/'raw'/'nvd'
    folder.mkdir(parents=True, exist_ok=True)
    target = folder/(digest+'.json.gz')
    if target.exists():
        verify_nvd_file(target, info, digest)
        LOG.info('Reusing verified cached NVD feed: %s', target.name)
    else:
        with tempfile.NamedTemporaryFile(dir=folder, suffix='.part', delete=False) as f:
            temp = Path(f.name)
        try:
            download_nvd_file(url,temp,get)
            verify_nvd_file(temp,info,digest)
            temp.replace(target)
        finally:
            temp.unlink(missing_ok=True)
    count = 0
    def counted_rows():
        nonlocal count
        for row in stream_nvd_rows(target,digest):
            count += 1
            yield row
    with db:
        db.executemany('''INSERT INTO nvd VALUES(?,?,?,?,?,?,?,?,?)
        ON CONFLICT(cve) DO UPDATE SET published=excluded.published,modified=excluded.modified,
        status=excluded.status,cvss=excluded.cvss,cvss_version=excluded.cvss_version,
        cvss_source=excluded.cvss_source,cvss_type=excluded.cvss_type,digest=excluded.digest
        WHERE excluded.modified >= nvd.modified''',counted_rows())
        manifest(db,'nvd',partition,digest,url,count)
    return f'LOADED {count} feed rows'


def load_kev(db,root,get=download):
    data = get(KEV)
    digest = sha(data)
    if already(db,'kev','current',digest) and db.execute('SELECT COUNT(*) FROM kev').fetchone()[0]>0:
        current = db.execute('SELECT digest FROM kev LIMIT 1').fetchone()[0]
        if current==digest:
            return 'SKIPPED unchanged catalog'
    payload=json.loads(data)
    entries=payload['vulnerabilities']
    if not entries or payload['count']!=len(entries):
        raise ValueError('KEV catalog count mismatch')
    rows=[]
    seen=set()
    for item in entries:
        ident=check_cve(item['cveID'])
        if ident in seen: raise ValueError('Duplicate KEV CVE')
        seen.add(ident)
        date.fromisoformat(item['dateAdded']); date.fromisoformat(item['dueDate'])
        rows.append((ident,item.get('vendorProject'),item.get('product'),item['dateAdded'],item['dueDate'],item.get('knownRansomwareCampaignUse'),digest))
    raw_store(data,root,'kev',digest,'.json')
    with db:
        db.execute('DELETE FROM kev')
        db.executemany('INSERT INTO kev VALUES(?,?,?,?,?,?,?)',rows)
        if not already(db,'kev','current',digest): manifest(db,'kev','current',digest,KEV,len(rows))
    return f'LOADED {len(rows)} catalog rows'


def epss_rows(data, expected_date, digest):
    import io
    with gzip.GzipFile(fileobj=io.BytesIO(data)) as zipped:
        with io.TextIOWrapper(zipped,encoding='utf-8-sig',newline='') as f:
            comment=f.readline().strip()
            if not comment.startswith('#'):
                raise ValueError('EPSS metadata missing')
            fields=dict(part.split(':',1) for part in comment.lstrip('#').split(',') if ':' in part)
            raw_score_date=fields.get('score_date','').strip()
            model=fields.get('model_version','').strip()
            try:
                if re.fullmatch(r'\d{4}-\d{2}-\d{2}', raw_score_date):
                    score_date=date.fromisoformat(raw_score_date).isoformat()
                else:
                    stamp=datetime.fromisoformat(raw_score_date.replace('Z','+00:00'))
                    if stamp.tzinfo is None:
                        raise ValueError('EPSS timestamp has no timezone')
                    score_date=stamp.astimezone(timezone.utc).date().isoformat()
            except ValueError as exc:
                raise ValueError(f'Invalid EPSS score date: {raw_score_date}') from exc
            if score_date!=expected_date or not model:
                raise ValueError(f'Unexpected EPSS metadata: {comment}')
            reader=csv.DictReader(f)
            if not {'cve','epss','percentile'} <= set(reader.fieldnames or []):
                raise ValueError('Unexpected EPSS header')
            seen=set()
            for row in reader:
                ident=check_cve(row['cve'])
                if ident in seen: raise ValueError('Duplicate EPSS CVE')
                seen.add(ident)
                score,percentile=float(row['epss']),float(row['percentile'])
                if not (0<=score<=1 and 0<=percentile<=1): raise ValueError('Invalid EPSS score')
                yield (ident,score_date,score,percentile,model,digest)
            if not seen: raise ValueError('Empty EPSS feed')


def load_epss(db,root,day,get=download):
    date.fromisoformat(day)
    url=EPSS+day+'.csv.gz'
    data=get(url); digest=sha(data)
    if already(db,'epss',day,digest):
        current=db.execute('SELECT digest FROM epss WHERE score_date=? LIMIT 1',(day,)).fetchone()
        if current and current[0]==digest: return 'SKIPPED unchanged snapshot'
    raw_store(data,root,'epss',digest,'.csv.gz')
    with db:
        db.execute('DELETE FROM epss WHERE score_date=?',(day,))
        db.executemany('INSERT INTO epss VALUES(?,?,?,?,?,?)',epss_rows(data,day,digest))
        count=db.execute('SELECT COUNT(*) FROM epss WHERE score_date=?',(day,)).fetchone()[0]
        if not already(db,'epss',day,digest): manifest(db,'epss',day,digest,url,count)
    return f'LOADED {count} score rows'


def load_certin(db,root,repo=ROOT):
    # Reuse actual previously downloaded details, no network calls.
    folders=sorted((repo/'data/raw/certin/details').glob('CIVN-*'))
    count=0
    for folder in folders:
        files=sorted(folder.glob('*.json'))
        if not files: continue
        r=json.loads(files[-1].read_text(encoding='utf-8'))
        if r['advisory_id']!=folder.name or not re.fullmatch(r'CIVN-\d{4}-\d+',folder.name):
            raise ValueError('CERT-In advisory mismatch')
        path=(repo/r['raw_html_path']).resolve()
        if not path.is_relative_to(repo.resolve()) or sha(path.read_bytes())!=r['raw_sha256']:
            raise ValueError('CERT-In HTML integrity failure')
        ids=r['cve_ids']
        if not isinstance(ids,list) or len(set(ids))!=len(ids) or len(ids)!=r['cve_count']:
            raise ValueError('CERT-In CVE count mismatch')
        if not ids: continue
        rows=[(folder.name,check_cve(c),r.get('issue_date'),r.get('severity'),r.get('source_url'),r['raw_sha256']) for c in ids]
        with db:
            db.execute('DELETE FROM certin WHERE advisory=?',(folder.name,))
            db.executemany('INSERT INTO certin VALUES(?,?,?,?,?,?)',rows)
        count+=len(rows)
    if not count: raise ValueError('No usable CERT-In details; run existing ingest_certin.py first')
    return f'LOADED {count} advisory-CVE links (local snapshots)'


def run_job(db,source,partition,fn):
    with db:
        cursor=db.execute('INSERT INTO runs(source,partition_id,started_at,status) VALUES(?,?,?,?)',(source,partition,now(),'RUNNING'))
        job=cursor.lastrowid
    try:
        detail=fn()
        status='SKIPPED' if detail.startswith('SKIPPED') else 'SUCCESS'
    except Exception as e:
        status='FAILED'; detail=f'{type(e).__name__}: {e}'
    with db:
        db.execute('UPDATE runs SET finished_at=?,status=?,detail=? WHERE id=?',(now(),status,detail,job))
    print(f'{source}/{partition}: {status} | {detail}',flush=True)
    return status!='FAILED'


def report(db):
    queries={
        'NVD unique CVEs':'SELECT COUNT(*) FROM nvd',
        'KEV catalog CVEs':'SELECT COUNT(*) FROM kev',
        'EPSS daily score rows':'SELECT COUNT(*) FROM epss',
        'EPSS distinct dates':'SELECT COUNT(DISTINCT score_date) FROM epss',
        'CERT-In advisory-CVE links':'SELECT COUNT(*) FROM certin',
        'NVD matched KEV':'SELECT COUNT(*) FROM risk_signals WHERE in_kev=1',
        'NVD matched latest EPSS':'SELECT COUNT(*) FROM risk_signals WHERE epss IS NOT NULL',
        'NVD matched CERT-In':'SELECT COUNT(*) FROM risk_signals WHERE certin_advisory_count>0',
        'KEV outside loaded NVD scope':'SELECT COUNT(*) FROM kev LEFT JOIN nvd USING(cve) WHERE nvd.cve IS NULL',
        'CERT-In CVEs outside loaded NVD scope':'SELECT COUNT(DISTINCT certin.cve) FROM certin LEFT JOIN nvd USING(cve) WHERE nvd.cve IS NULL',
    }
    print('\n--- RECONCILIATION ---')
    for label,q in queries.items(): print(f'{label}: {db.execute(q).fetchone()[0]}')
    print('Latest run per source/partition:')
    for row in db.execute('SELECT source,partition_id,status,detail FROM runs WHERE id IN (SELECT MAX(id) FROM runs GROUP BY source,partition_id) ORDER BY source,partition_id'):
        print(' | '.join(str(value) if value is not None else '(no detail recorded)' for value in row))


def recover_interrupted(db):
    # Operator must ensure no other pipeline process is active.
    with db:
        return db.execute("UPDATE runs SET status='INTERRUPTED', finished_at=?, detail=? WHERE status='RUNNING'",
                          (now(),'Operator recovery: previous process ended before final status; exact stop time unknown')).rowcount


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--nvd',nargs='+',choices=[str(y) for y in range(2002,date.today().year+1)]+['modified'])
    parser.add_argument('--kev',action='store_true')
    parser.add_argument('--epss',nargs='+',metavar='YYYY-MM-DD')
    parser.add_argument('--certin',action='store_true')
    parser.add_argument('--report',action='store_true')
    parser.add_argument('--recover-interrupted',action='store_true', help='Mark orphan RUNNING jobs interrupted; use only when no other pipeline is active')
    args=parser.parse_args()
    if not any(vars(args).values()): parser.error('Choose at least one source or --report')
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    db=connect(DATA/'warehouse.sqlite3')
    outcomes=[]
    try:
        if args.recover_interrupted:
            print(f'Recovered interrupted runs: {recover_interrupted(db)}')
        for part in args.nvd or []: outcomes.append(run_job(db,'nvd',part,lambda:load_nvd(db,DATA,part)))
        if args.kev: outcomes.append(run_job(db,'kev','current',lambda:load_kev(db,DATA)))
        for day in args.epss or []: outcomes.append(run_job(db,'epss',day,lambda:load_epss(db,DATA,day)))
        if args.certin: outcomes.append(run_job(db,'certin','local',lambda:load_certin(db,DATA)))
        report(db)
    finally: db.close()
    return 0 if all(outcomes) else 1

if __name__=='__main__':
    raise SystemExit(main())
