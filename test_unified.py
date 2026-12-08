import unittest
from unittest.mock import patch
from tempfile import TemporaryDirectory
from pathlib import Path
from datetime import timedelta
from fastapi.testclient import TestClient
import app, collector as c, sysdig_collector as sd

class UnifiedTests(unittest.TestCase):
    def test_sysdig_normalization_pagination(self):
        api=sd.Sysdig('test')
        t=c.now(); ts=c.iso(t-timedelta(days=1)); old=c.iso(t-timedelta(days=40))
        responses=[{'data':[{'resultId':'r1','resourceId':'h1','resourceType':'host','lastScanAt':ts}], 'nextCursor':'abc','total':2},
                   {'vulnerabilities':[{'cve':'CVE-2025-1234','publishedDate':old,'cvssScore':9.2},{'cve':'CVE-2025-1234','publishedDate':old,'cvssScore':9.2},{'id':'obsolete-os','obsolete':True}]},
                   {'data':[{'resultId':'r2','resourceId':'h2','resourceType':'host','lastScanAt':ts}],'total':2},
                   {'vulnerabilities':[]}]
        with patch.object(api,'fetch',side_effect=responses) as fetch:
            assets,defs=api.inventory()
            self.assertEqual(fetch.call_count,4)
        m,obs=c.aggregate(assets,defs,t)
        self.assertEqual((m['inventaire'],m['stock'],m['hors_sla'],m['obsolescence'],m['conformes_30j']),(2,1,1,1,1))
        self.assertEqual(m['Critique'],1)
    def test_unknown_schema_fails(self):
        api=sd.Sysdig('test')
        with patch.object(api,'fetch',return_value={'unrecognized':[]}):
            with self.assertRaises(RuntimeError):list(api.rows())
    def test_missing_asset_id_fails(self):
        api=sd.Sysdig('test')
        with patch.object(api,'rows',return_value=[{'id':'result','type':'host'}]):
            with self.assertRaises(RuntimeError):api.inventory()
    def test_common_history_weighted_rates_and_filters(self):
        with TemporaryDirectory() as tmp:
            a,b=Path(tmp)/'r.db',Path(tmp)/'s.db'; end=app.today(); start=end-timedelta(days=2)
            t=c.date_floor(end)-timedelta(seconds=1)
            defs={'v':{'title':'test','categories':'test','published':c.iso(t-timedelta(days=45)),'cvss_v3_score':9}}
            m,o=c.aggregate({'same':(t,{'v'}),'clean':(t,set())},defs,t);c.save_snapshot(t,'live',m,o,a)
            m,o=c.aggregate({'same':(t,set())},defs,t);c.save_snapshot(t,'live',m,o,b)
            m,o=c.aggregate({'a':(t,set())},defs,t+timedelta(days=1));c.save_snapshot(t+timedelta(days=1),'live',m,o,a)
            with patch.object(app,'data_path',side_effect=lambda mode,platform='rapid7':a if platform=='rapid7' else b):
                combined=app.report('live',start,end,'day',False,platform='all')
                self.assertEqual(combined['observations'],1)
                self.assertEqual(combined['last']['inventaire'],3)
                self.assertEqual(combined['last']['stock'],1)
                self.assertAlmostEqual(combined['last']['patch_rate'],200/3)
                self.assertIsNone(combined['trend'][-1]['snapshot'])
                self.assertEqual(app.report('live',start,end,'day',False,platform='rapid7')['observations'],2)
                self.assertEqual(app.report('live',start,end,'day',False,platform='sysdig')['observations'],1)
    def test_refresh_partial_failure(self):
        with patch.object(app,'configured',return_value=True),patch.object(c,'collect',return_value={'stock':8}),patch.object(sd,'collect',side_effect=RuntimeError('test error')):
            with TestClient(app.app) as client:
                r=client.post('/api/sync?platform=all',headers={'X-Dashboard-Token':app.TOKEN})
                self.assertEqual(r.status_code,200);result=r.json()
                self.assertFalse(result['ok']);self.assertTrue(result['results']['rapid7']['ok']);self.assertFalse(result['results']['sysdig']['ok'])
                self.assertEqual(client.get('/api/report?platform=bad').status_code,400)

if __name__=='__main__':unittest.main()
