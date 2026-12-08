import unittest
from datetime import timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from fastapi.testclient import TestClient
import app, collector as c

class WebTests(unittest.TestCase):
    def test_report_empty_and_missing_buckets(self):
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/'history.sqlite3'
            end=app.today(); start=end-timedelta(days=2)
            result=app.report('live',start,end,'day',False,path)
            self.assertIsNone(result['last'])
            self.assertEqual(len(result['trend']),3)
            self.assertTrue(all(x['scanned'] is None for x in result['trend']))
            t=c.date_floor(end-timedelta(days=1)); m, obs=c.aggregate({'a':(t,set())},{},t)
            c.save_snapshot(t,'live',m,obs,path)
            result=app.report('live',start,end,'day',False,path)
            self.assertEqual(result['observations'],1)
            self.assertEqual(result['last']['stock'],0)
            self.assertEqual(result['trend'][1]['scanned'],1)
            self.assertIsNone(result['trend'][2]['scanned'])
    def test_routes(self):
        with TemporaryDirectory() as tmp, patch.object(app,'DEMO',Path(tmp)/'demo.sqlite3'):
            with TestClient(app.app) as client:
                self.assertEqual(client.get('/').status_code,200)
                self.assertEqual(client.get('/static/dashboard.js').status_code,200)
                self.assertEqual(client.get('/api/report?start=bad').status_code,400)
                self.assertEqual(client.post('/api/sync').status_code,403)
                result=client.get('/api/report?mode=demo&granularity=day').json()
                self.assertEqual(result['observations'],30)
                self.assertEqual(len(result['trend']),30)
                self.assertGreater(result['last']['stock'],0)
                response=client.get('/api/export?mode=demo')
                self.assertEqual(response.status_code,200)
                self.assertIn(';demo;',response.text)
if __name__=='__main__': unittest.main()
