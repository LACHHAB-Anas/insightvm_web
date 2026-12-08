import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock
import collector as app

T = datetime(2026, 12, 8, 12, tzinfo=timezone.utc)

class Tests(unittest.TestCase):
    def test_sla_and_exclusions(self):
        def v(days, score, category='Linux'):
            return {'title':'Normal check','categories':category,'published':app.iso(T-timedelta(days=days)) if days is not None else None,'cvss_v3_score':score}
        defs={'a':v(31,9.2),'b':v(30,7.2),'c':v(None,4.2),'d':v(500,10,'Obsolete OS')}
        assets={'1':(T,{'a','b','d'}),'2':(T,{'a'}),'3':(T,{'c','missing'}),'4':(T,{'d'}),'5':(None,set())}
        m, obs=app.aggregate(assets,defs,T)
        self.assertEqual((m['stock'],m['anciennes'],m['récentes'],m['inconnues']),(4,2,1,1))
        self.assertEqual((m['hors_sla'],m['conformes_30j'],m['indéterminés_30j']),(2,1,1))
        self.assertEqual((m['obsolescence'],m['classification_inconnue']),(2,1))
        self.assertEqual(sum(m[b] for b in app.BANDS),m['stock'])
        with TemporaryDirectory() as d:
            path=Path(d)/'history.db'
            app.save_snapshot(T,'live',m,obs,path)
            self.assertEqual(app.coverage(T.date(),T.date(),path=path),4)
            self.assertIsNone(app.coverage(T.date()-timedelta(days=31),T.date()-timedelta(days=1),path=path))
            self.assertFalse(app.save_snapshot(T,'historical_api',m,obs,path))
            app.save_snapshot(T+timedelta(days=1),'live',m,obs,path)
            self.assertEqual(app.coverage(T.date(),T.date()+timedelta(days=1),path=path),4)
    def test_pagination_cursor(self):
        def response(data,meta,links):
            r=Mock(status_code=200)
            r.json.return_value={'data':data,'metadata':meta,'links':links}
            return r
        with app.Rapid7('fake-key') as api:
            api.session.post=Mock(side_effect=[response([{'id':'one'}],{'totalResources':2,'cursor':'next'},[{'rel':'next'}]),response([{'id':'two'}],{'totalResources':2},[])])
            self.assertEqual([x['id'] for x in api.pages('assets',size=1)],['one','two'])
            self.assertEqual(api.session.post.call_args.kwargs['params']['cursor'],'next')
    def test_dedup_and_no_remediated(self):
        with app.Rapid7('fake-key') as api:
            api.pages=Mock(side_effect=[iter([{'id':'a','last_assessed_for_vulnerabilities':app.iso(T),'total_vulnerabilities':2,'same':[{'vulnerability_id':'v'},{'vulnerability_id':'v'}],'remediated':[{'vulnerability_id':'fixed'}]}]),iter([{'id':'v','categories':'Linux','title':'Example'}])])
            assets, defs=api.inventory(T,'live')
            self.assertEqual(assets['a'][1],{'v'})
            self.assertEqual(set(defs),{'v'})
    def test_reject_incomplete(self):
        with app.Rapid7('fake-key') as api:
            api.pages=Mock(return_value=iter([{'id':'a','total_vulnerabilities':3,'same':[]}]))
            with self.assertRaises(RuntimeError):
                api.inventory(T,'live')

if __name__=='__main__':
    unittest.main()
