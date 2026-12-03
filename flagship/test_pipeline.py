"""Synthetic unit-test fixtures only; never used by live ingestion."""
import gzip
import io
from contextlib import redirect_stdout
import json
import tempfile
import unittest
from pathlib import Path

import pipeline as p

CVE='CVE-2025-12345'
DAY='2026-12-01'


def nvd_fixture(modified='2025-01-02T00:00:00.000',score=8.0):
    payload={'totalResults':1,'vulnerabilities':[{'cve':{'id':CVE,'published':'2025-01-01T00:00:00.000','lastModified':modified,'vulnStatus':'Analyzed','metrics':{'cvssMetricV31':[{'type':'Primary','source':'nvd@nist.gov','cvssData':{'version':'3.1','baseScore':score}}]}}}]}
    data=json.dumps(payload).encode()
    return {'meta':f'size:{len(data)}\nsha256:{p.sha(data)}\n'.encode(),'gz':gzip.compress(data)}


def getter(fixture):
    return lambda url:fixture['meta' if url.endswith('.meta') else 'gz']


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.root=Path(self.temp.name)
        self.db=p.connect(self.root/'test.sqlite3')

    def tearDown(self):
        self.db.close(); self.temp.cleanup()

    def test_nvd_idempotency_and_update(self):
        f=nvd_fixture()
        self.assertIn('LOADED',p.load_nvd(self.db,self.root,'2025',getter(f)))
        self.assertIn('SKIPPED',p.load_nvd(self.db,self.root,'2025',getter(f)))
        newer=nvd_fixture('2025-01-03T00:00:00.000',9.0)
        p.load_nvd(self.db,self.root,'modified',getter(newer))
        self.assertEqual(self.db.execute('SELECT COUNT(*),MAX(cvss) FROM nvd').fetchone(),(1,9.0))
        older=nvd_fixture('2025-01-01T00:00:00.000',1.0)
        p.load_nvd(self.db,self.root,'2025',getter(older))
        self.assertEqual(self.db.execute('SELECT cvss FROM nvd').fetchone()[0],9.0)

    def test_checksum_failure(self):
        f=nvd_fixture(); f['meta']=f['meta'].replace(p.sha(gzip.decompress(f['gz'])).encode(),b'0'*64)
        with self.assertRaises(ValueError): p.load_nvd(self.db,self.root,'2025',getter(f))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM loads').fetchone()[0],0)

    def test_stream_large_entry_and_cached_feed(self):
        obj=json.loads(gzip.decompress(nvd_fixture()['gz']))
        obj['vulnerabilities'][0]['cve']['descriptions']=[{'lang':'en','value':'a'*140000}]
        second=json.loads(json.dumps(obj['vulnerabilities'][0]))
        second['cve']['id']='CVE-2025-12346'
        # Put totalResults after array, and exercise buffer boundaries.
        obj={'vulnerabilities':[obj['vulnerabilities'][0],second],'totalResults':2}
        data=json.dumps(obj).encode()
        digest=p.sha(data)
        folder=self.root/'raw'/'nvd'; folder.mkdir(parents=True)
        (folder/(digest+'.json.gz')).write_bytes(gzip.compress(data))
        def get(url):
            if not url.endswith('.meta'): self.fail('Unexpected feed redownload')
            return f'size:{len(data)}\nsha256:{digest}\n'.encode()
        self.assertEqual(p.load_nvd(self.db,self.root,'2025',get),'LOADED 2 feed rows')
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM nvd').fetchone()[0],2)

    def test_stream_count_mismatch_rolls_back(self):
        obj=json.loads(gzip.decompress(nvd_fixture()['gz']))
        obj['totalResults']=2
        data=json.dumps(obj).encode()
        f={'meta':f'size:{len(data)}\nsha256:{p.sha(data)}\n'.encode(),'gz':gzip.compress(data)}
        with self.assertRaises(ValueError): p.load_nvd(self.db,self.root,'2025',getter(f))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM nvd').fetchone()[0],0)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM loads').fetchone()[0],0)

    def test_stream_duplicate_rolls_back(self):
        obj=json.loads(gzip.decompress(nvd_fixture()['gz']))
        obj['vulnerabilities']*=2; obj['totalResults']=2
        data=json.dumps(obj).encode()
        f={'meta':f'size:{len(data)}\nsha256:{p.sha(data)}\n'.encode(),'gz':gzip.compress(data)}
        with self.assertRaises(ValueError): p.load_nvd(self.db,self.root,'2025',getter(f))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM nvd').fetchone()[0],0)

    def test_interrupted_report_and_recovery(self):
        with self.db:
            self.db.execute("INSERT INTO runs(source,partition_id,started_at,status) VALUES('nvd','2026',?,'RUNNING')",(p.now(),))
        with redirect_stdout(io.StringIO()) as output: p.report(self.db)
        self.assertIn('RUNNING | (no detail recorded)',output.getvalue())
        self.assertEqual(p.recover_interrupted(self.db),1)
        self.assertEqual(p.recover_interrupted(self.db),0)
        self.assertEqual(self.db.execute('SELECT status FROM runs').fetchone()[0],'INTERRUPTED')

    def test_kev_replay(self):
        data=json.dumps({'count':1,'vulnerabilities':[{'cveID':CVE,'dateAdded':'2025-01-01','dueDate':'2025-01-20'}]}).encode()
        p.load_kev(self.db,self.root,lambda _:data)
        self.assertIn('SKIPPED',p.load_kev(self.db,self.root,lambda _:data))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM kev').fetchone()[0],1)

    def test_epss_and_join(self):
        p.load_nvd(self.db,self.root,'2025',getter(nvd_fixture()))
        for day,score in [('2026-11-24',0.3),(DAY,0.8)]:
            data=gzip.compress(f'#model_version:v2025.03.14,score_date:{day}\ncve,epss,percentile\n{CVE},{score},0.9\n'.encode())
            p.load_epss(self.db,self.root,day,lambda _:data)
            self.assertIn('SKIPPED',p.load_epss(self.db,self.root,day,lambda _:data))
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM epss').fetchone()[0],2)
        self.assertEqual(self.db.execute('SELECT epss,review_bucket FROM risk_signals').fetchone(),(0.8,'EPSS_GE_0_5'))

    def test_epss_live_metadata_format(self):
        # Metadata observed in the real response; CVE/score row is synthetic.
        data=gzip.compress(f'#model_version:v2026.06.15,score_date:2026-12-01T12:00:22Z\ncve,epss,percentile\n{CVE},0.3,0.5\n'.encode())
        p.load_epss(self.db,self.root,DAY,lambda _:data)
        self.assertEqual(self.db.execute('SELECT score_date,model FROM epss').fetchone(),(DAY,'v2026.06.15'))
        self.assertIn('SKIPPED',p.load_epss(self.db,self.root,DAY,lambda _:data))

    def test_epss_wrong_date_rejected(self):
        data=gzip.compress(f'#model_version:v2026.06.15,score_date:2026-12-02T12:00:22Z\ncve,epss,percentile\n{CVE},0.3,0.5\n'.encode())
        with self.assertRaises(ValueError): p.load_epss(self.db,self.root,DAY,lambda _:data)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM epss').fetchone()[0],0)

    def test_epss_transaction_rollback(self):
        data=gzip.compress(f'#model_version:v2025.03.14,score_date:{DAY}\ncve,epss,percentile\n{CVE},0.3,0.5\n{CVE},0.7,0.8\n'.encode())
        with self.assertRaises(ValueError): p.load_epss(self.db,self.root,DAY,lambda _:data)
        self.assertEqual(self.db.execute('SELECT COUNT(*) FROM epss').fetchone()[0],0)

    def test_failure_isolation(self):
        def fail(): raise RuntimeError('test failure')
        self.assertFalse(p.run_job(self.db,'example','a',fail))
        self.assertTrue(p.run_job(self.db,'example','b',lambda:'LOADED 1'))
        self.assertEqual(self.db.execute('SELECT status FROM runs ORDER BY id').fetchall(),[('FAILED',),('SUCCESS',)])

    def test_certin_join(self):
        folder=self.root/'data/raw/certin/details/CIVN-2025-0001'; folder.mkdir(parents=True)
        html=folder/'sample.html'; html.write_bytes(b'Test fixture only')
        r={'advisory_id':folder.name,'raw_html_path':html.relative_to(self.root).as_posix(),'raw_sha256':p.sha(html.read_bytes()),'cve_ids':[CVE],'cve_count':1}
        (folder/'sample.json').write_text(json.dumps(r))
        p.load_nvd(self.db,self.root,'2025',getter(nvd_fixture()))
        p.load_certin(self.db,self.root,self.root); p.load_certin(self.db,self.root,self.root)
        self.assertEqual(self.db.execute('SELECT certin_advisory_count FROM risk_signals').fetchone()[0],1)
        html.write_bytes(b'changed')
        with self.assertRaises(ValueError): p.load_certin(self.db,self.root,self.root)

if __name__=='__main__': unittest.main()
