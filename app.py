"""Local FastAPI dashboard. Rapid7 credentials never reach the browser."""
from __future__ import annotations
import csv
import io
import os
import secrets
import requests
import threading
from datetime import date, timedelta
from pathlib import Path
from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from fastapi.templating import Jinja2Templates
import collector as c
import sysdig_collector as sd
from concurrent.futures import ThreadPoolExecutor

app = FastAPI(title='InsightVM Dashboard', docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1','localhost','testserver'])
app.mount('/static', StaticFiles(directory=c.ROOT/'static'), name='static')
templates=Jinja2Templates(directory=c.ROOT/'templates')
TOKEN = secrets.token_urlsafe(32)
DEMO = c.ROOT / 'data' / 'demo.sqlite3'
LOCK = threading.Lock()
DEMO_LOCK = threading.Lock()
DEMO_SYSDIG = c.ROOT / 'data' / 'demo_sysdig.sqlite3'
SOURCES = {'rapid7': 'Rapid7 InsightVM', 'sysdig': 'Sysdig Secure'}
STATUS = {}

def today():
    return c.now().astimezone(c.TZ).date()

def data_path(mode, platform="rapid7"):
    demo_path = DEMO if platform == "rapid7" else DEMO_SYSDIG
    if mode == 'demo':
        with DEMO_LOCK:
            if not demo_path.exists() or not c.read_snapshots(today(), today(), demo_path):
                c.demo(demo_path, seed=42 if platform == "rapid7" else 81, base=120 if platform == "rapid7" else 65)
        return demo_path
    if mode != 'live':
        raise ValueError('Source inconnue.')
    return c.DB if platform == "rapid7" else sd.DB

def options(request):
    mode = request.query_params.get('mode', 'live')
    end = date.fromisoformat(request.query_params.get('end', str(today())))
    start = date.fromisoformat(request.query_params.get('start', str(end-timedelta(days=29))))
    if not start <= end <= today() or (end-start).days > 366*3:
        raise ValueError('Période invalide (maximum trois ans, pas de date future).')
    granularity = request.query_params.get('granularity', 'month')
    if granularity not in ('day','month'):
        raise ValueError('Granularité inconnue.')
    return mode, start, end, granularity, request.query_params.get('estimates') == '1'

def buckets(start, end, granularity):
    d=start
    while d<=end:
        if granularity=='day':
            hi=d; label=d.isoformat()
        else:
            nxt=(d.replace(day=28)+timedelta(days=4)).replace(day=1)
            hi=min(end,nxt-timedelta(days=1)); label=d.strftime('%Y-%m')
        yield label,d,hi
        d=hi+timedelta(days=1)

def single_report(mode,start,end,granularity,estimates,path=None):
    path=path or data_path(mode)
    def records(lo,hi):
        return [r for r in c.read_snapshots(lo,hi,path) if estimates or r['source']=='live']
    rows=records(start,end)
    days=(end-start).days+1
    prev_start=start-timedelta(days=days); prev_end=start-timedelta(days=1)
    previous=records(prev_start,prev_end)
    last=rows[-1] if rows else None
    prior=previous[-1] if previous else None
    def covered(lo,hi):
        return c.coverage(lo,hi,path=path,include_estimates=estimates)
    def rates(r):
        if not r: return None
        return {**r,'patch_rate':100*r['conformes_30j']/r['évalués_30j'] if r['évalués_30j'] else None,
                'coverage_rate':100*r['évalués_30j']/r['inventaire'] if r['inventaire'] else None}
    trend=[]
    # One row per reporting bucket, including explicit nulls for missing history.
    for label,lo,hi in buckets(start,end,granularity):
        subset=[r for r in rows if lo.isoformat()<=r['jour']<=hi.isoformat()]
        trend.append({'label':label,'start':str(lo),'end':str(hi),'scanned':covered(lo,hi) if subset else None,
                      'observations':len(subset),'snapshot':rates(subset[-1]) if subset else None})
    warnings=[]
    if len(rows)<days: warnings.append(f'Historique partiel : {len(rows)} / {days} jours documentés. Les absences ne sont pas des zéros.')
    if last and last['jour']!=str(end): warnings.append('Les cartes de stock utilisent le dernier état disponible dans la période, pas nécessairement la date de fin.')
    if any(r['source']!='live' for r in rows): warnings.append('Reconstruction historique indicative : population, rétention et métadonnées à valider.')
    if rows and (len({r['règle'] for r in rows+previous})>1 or last['règle']!=c.RULE): warnings.append('Les règles d’exclusion ont changé ; les comparaisons peuvent être affectées.')
    return {'mode':mode,'start':str(start),'end':str(end),'days':days,'observations':len(rows),'last':rates(last),'previous':rates(prior),
            'scanned':covered(start,end) if rows else None,'previous_scanned':covered(prev_start,prev_end) if previous else None,
            'previous_start':str(prev_start),'previous_end':str(prev_end),'previous_observations':len(previous),
            'trend':trend,'records':[rates(r) for r in rows], 'warnings':warnings,'rule':c.RULE,
            'bands':list(c.BANDS),'today':str(today()),'configured':bool(os.getenv('RAPID7_API_KEY'))}

def selected(request):
    p=request.query_params.get('platform','all')
    if p not in ('all',*SOURCES):raise ValueError('Collecteur inconnu.')
    return p

def configured(p):
    return bool(os.getenv('RAPID7_API_KEY' if p=='rapid7' else 'SYSDIG_API_TOKEN'))

def report(mode,start,end,granularity,estimates,path=None,platform='rapid7'):
    if path is not None:
        return single_report(mode,start,end,granularity,estimates,path)
    keys=list(SOURCES) if platform=='all' else [platform]
    paths={k:data_path(mode,k) for k in keys}
    reports={k:single_report(mode,start,end,granularity,estimates,paths[k]) for k in keys}
    details=[]
    for k in keys:
        latest=c.read_snapshots(date(2000,1,1),today(),paths[k]); last=latest[-1] if latest else None
        details.append({'platform':k,'name':SOURCES[k],'configured':configured(k),'last_capture':last['capture'] if last else None,'stock':reports[k]['last']['stock'] if reports[k]['last'] else None,'scanned':reports[k]['scanned'],'overdue':reports[k]['last']['hors_sla'] if reports[k]['last'] else None,'status':STATUS.get(k) if mode=='live' else None})
    if len(keys)==1:
        result=reports[keys[0]]
    else:
        days=(end-start).days+1; ps=start-timedelta(days=days); pe=start-timedelta(days=1)
        def combine(lo,hi):
            indexed=[{r['jour']:r for r in c.read_snapshots(lo,hi,paths[k]) if estimates or r['source']=='live'} for k in keys]
            output=[]
            for d in sorted(set(indexed[0]).intersection(indexed[1])):
                a,b=(x[d] for x in indexed)
                if a['règle']!=b['règle']:continue
                row={k:a[k]+b[k] for k in a if isinstance(a[k],(float,int)) and isinstance(b.get(k),(float,int))}
                row.update(jour=d,capture=max(a['capture'],b['capture']),source='live' if a['source']==b['source']=='live' else 'historical_api',règle=a['règle'])
                row['patch_rate']=100*row['conformes_30j']/row['évalués_30j'] if row['évalués_30j'] else None
                row['coverage_rate']=100*row['évalués_30j']/row['inventaire'] if row['inventaire'] else None
                # Cannot deduplicate identifiers between products from aggregate data.
                row['définitions_distinctes']=None
                output.append(row)
            return output
        rows=combine(start,end); prev=combine(ps,pe)
        def covered(lo,hi,subset):
            if not subset:return None
            cutoff=date.fromisoformat(subset[-1]['jour'])
            vals=[c.coverage(lo,cutoff,path=paths[k],include_estimates=estimates) for k in keys]
            return sum(vals) if all(v is not None for v in vals) else None
        trend=[]
        for label,lo,hi in buckets(start,end,granularity):
            subset=[r for r in rows if str(lo)<=r['jour']<=str(hi)]
            trend.append(dict(label=label,start=str(lo),end=str(hi),scanned=covered(lo,hi,subset),observations=len(subset),snapshot=subset[-1] if subset else None))
        result={**reports['rapid7'],'last':rows[-1] if rows else None,'previous':prev[-1] if prev else None,'observations':len(rows),'previous_observations':len(prev),'scanned':covered(start,end,rows),'previous_scanned':covered(ps,pe,prev),'trend':trend,'records':rows,'warnings':[
            'Vue SI : somme des enregistrements Rapid7 + Sysdig, sans déduplication inter-outils. Un hôte commun peut être compté deux fois.',
            'Le périmètre Sysdig couvre les ressources runtime retournées par l’API ; pas les ressources non inventoriées, ni les images CI/CD ou registry seules.',
            f'Historique commun : {len(rows)} / {days} jours. Seules les dates avec les deux sources sont agrégées. Les absences ne sont pas des zéros.',
        ]}
        if rows and rows[-1]['jour']!=str(end):result['warnings'].append('Dernier état commun antérieur à la date de fin.')
        if any(r['source']!='live' for r in rows):result['warnings'].append('Des estimations historiques sont incluses.')
    result['platform']=platform;result['platforms']=details;result['configured']=any(configured(k) for k in keys)
    if platform=='sysdig':result['warnings'].append('Couverture Sysdig limitée aux ressources runtime remontées par l’API. Les dates de scan absentes ne sont pas remplacées par la date de collecte.')
    return result

@app.middleware("http")
async def security(request: Request, call_next):
    response=await call_next(request)
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    response.headers['Content-Security-Policy']="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"
    return response

@app.get('/')
def index(request: Request):
    return templates.TemplateResponse(request=request, name='index.html', context={'token':TOKEN,'today':str(today()),'configured':any(configured(k) for k in SOURCES)})

@app.get('/api/report')
def api_report(request: Request):
    try: return JSONResponse(report(*options(request),platform=selected(request)))
    except ValueError as e: return JSONResponse({"error":str(e)},status_code=400)
    except Exception:
        c.LOG.exception('Report failed'); return JSONResponse({'error':'Lecture de l’historique impossible. Vérifier les logs locaux.'},status_code=500)

@app.get('/api/export')
def export(request: Request):
    try: result=report(*options(request),platform=selected(request))
    except ValueError as e: return JSONResponse({"error":str(e)},status_code=400)
    rows=[dict(r, platform=result['platform'], source='demo' if result['mode']=='demo' else r['source']) for r in result['records']]; out=io.StringIO(); fields=list(rows[0]) if rows else ['jour','source','stock']
    writer=csv.DictWriter(out,fieldnames=fields,delimiter=';'); writer.writeheader(); writer.writerows(rows)
    return Response('\ufeff'+out.getvalue(),media_type='text/csv',headers={'Content-Disposition':'attachment; filename="vulniq-kpi.csv"'})

@app.post('/api/sync')
def sync(request: Request):
    if not secrets.compare_digest(request.headers.get('X-Dashboard-Token',''),TOKEN): raise HTTPException(403)
    try:p=selected(request)
    except ValueError as e:return JSONResponse({'error':str(e)},status_code=400)
    keys=list(SOURCES) if p=='all' else [p]
    if not LOCK.acquire(blocking=False):return JSONResponse({'error':'Une synchronisation est déjà en cours.'},status_code=409)
    try:
        def run(k):
            if not configured(k):return {'ok':False,'message':'Clé API absente.'}
            try:
                m=c.collect() if k=='rapid7' else sd.collect()
                return {'ok':True,'message':'Collecte réussie.','metrics':m}
            except Exception as e:
                c.LOG.exception('Collecte %s interrompue',k)
                msg=str(e) if isinstance(e,(c.Rapid7HTTPError,RuntimeError,ValueError)) and not isinstance(e, requests.exceptions.RequestException) else 'Collecte interrompue ; consulter les logs locaux.'
                return {'ok':False,'message':msg}
        with ThreadPoolExecutor(max_workers=2) as pool: results=dict(zip(keys,pool.map(run,keys)))
        for k,r in results.items():STATUS[k]={'ok':r['ok'],'message':r['message'],'at':c.iso(c.now())}
        return JSONResponse({'ok':all(r['ok'] for r in results.values()),'results':results},status_code=200)
    finally:LOCK.release()

if __name__=='__main__':
    import sys
    if '--collect-all' in sys.argv:
        import logging
        logging.basicConfig(level=logging.INFO)
        failures=0
        for k in SOURCES:
            try: c.collect() if k=='rapid7' else sd.collect()
            except Exception: c.LOG.exception('Collecte %s échouée',k); failures+=1
        sys.exit(bool(failures))
    elif '--collect-sysdig' in sys.argv: sd.collect()
    elif len(sys.argv)>1: c.cli()
    else:
        import uvicorn
        uvicorn.run(app,host='127.0.0.1',port=8050)
