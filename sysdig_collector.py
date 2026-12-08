"""Read-only Sysdig Secure runtime collector. Schema adapter is configurable.
No inventory or finding is silently interpreted as empty on schema mismatch.
"""
import os, json, re
from urllib.parse import quote, urljoin, urlsplit
from pathlib import Path
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
import collector as c

BASE='https://eu1.app.sysdig.com'
PREFIX='/secure/vulnerability/v1/'
DB=Path(os.getenv('SYSDIG_DB',str(c.ROOT/'data'/'sysdig.sqlite3')))

# Candidate paths for common JSON shapes; exact tenant schema can be mapped via JSON.
DEFAULT={
 'rows':['data','items','results','data.items','data.results'],
 'cursor':['nextCursor','page.nextCursor','pagination.nextCursor','page.next','pagination.next','next'],
 'next_link':['links.next','_links.next.href','nextLink'],
 'total':['total','totalCount','page.total','pagination.total','page.totalCount'],
 'result_id':['resultId','scanResultId','result.id','id'],
 'asset_id':['resourceId','assetId','resource.id','asset.id','runtimeResource.id','workload.id','host.id'],
 'asset_type':['resourceType','assetType','resource.type','asset.type','runtimeResource.type','type'],
 'assessed':['lastScanAt','lastScannedAt','scanTime','scannedAt','scanTimestamp','scanDate','scanResult.scannedAt','result.scannedAt'],
 'findings':['vulnerabilities','data.vulnerabilities','result.vulnerabilities','data.result.vulnerabilities','findings'],
 'detail_assessed':['scannedAt','scanTime','scanTimestamp','scanDate','data.scannedAt','result.scannedAt'],
 'vuln_id':['cve','cveId','vulnerabilityId','vulnerability.id','vulnerability.name','name','id'],
 'title':['title','description','vulnerability.title','vulnerability.description'],
 'category':['categories','category','vulnerability.categories','vulnerability.category'],
 'published':['publishedDate','publishDate','publishedAt','publicationDate','published','vulnerability.publishedDate','vulnerability.publishDate'],
 'score':['cvssScore','cvss.score','cvssV3Score','cvssV3.score','vulnerability.cvssScore','vulnerability.cvss.score'],
 'obsolete':['obsolete','isObsolete','vulnerability.obsolete'],
 'finding_total':['totalVulnerabilities','vulnerabilityCount','data.totalVulnerabilities'],
 'has_more':['hasMore','pagination.hasMore','page.hasMore'],
 'page_size_param':'limit','cursor_param':'cursor','page_size':100
}

def mapping():
    p=os.getenv('SYSDIG_SCHEMA_FILE')
    return {**DEFAULT,**(json.loads(Path(p).read_text(encoding='utf-8')) if p else {})}

def get(obj,paths):
    if isinstance(paths,str): paths=[paths]
    for path in paths:
        v=obj
        for key in path.split('.'):
            if not isinstance(v,dict) or key not in v: break
            v=v[key]
        else:
            if v is not None: return v
    return None

def timestamp(v):
    if isinstance(v,(int,float)) and not isinstance(v,bool):
        from datetime import datetime,timezone
        try:return datetime.fromtimestamp(v/1000 if v>1e11 else v,timezone.utc)
        except (ValueError,OverflowError,OSError):return None
    return c.parse_dt(v)

def scalar(v):
    return str(v) if isinstance(v,(str,int)) and not isinstance(v,bool) and str(v).strip() else None

class Sysdig:
    def __init__(self, token, schema=None):
        if not token or not token.strip(): raise ValueError('SYSDIG_API_TOKEN manquant.')
        self.schema=schema or mapping(); self.session=requests.Session()
        self.session.headers.update({'Authorization':'Bearer '+token.strip(),'Accept':'application/json'})
        self.session.mount('https://', HTTPAdapter(max_retries=Retry(total=4,backoff_factor=1,status_forcelist=[429,500,502,503,504],allowed_methods=['GET'])))
    def __enter__(self):return self
    def __exit__(self,*args):self.session.close()
    def fetch(self,path,params=None):
        url=urljoin(BASE,path); u=urlsplit(url)
        if u.scheme!='https' or u.netloc!=urlsplit(BASE).netloc or not u.path.startswith(PREFIX):raise RuntimeError('Sysdig URL hors périmètre autorisé.')
        r=self.session.get(url,params=params,timeout=(10,90),allow_redirects=False)
        if r.status_code!=200:raise RuntimeError(f'Sysdig HTTP {r.status_code} : vérifier le token, les droits et le schéma API v1.')
        return r.json()
    def rows(self):
        s=self.schema; size=int(s['page_size']); path=PREFIX+'runtime-results'; params={s['page_size_param']:size}; seen=set(); count=0
        for _ in range(100000):
            doc=self.fetch(path,params); rows=doc if isinstance(doc,list) else get(doc,s['rows'])
            if not isinstance(rows,list) or any(not isinstance(x,dict) for x in rows):raise RuntimeError('Sysdig liste non reconnue : configurer SYSDIG_SCHEMA_FILE.')
            count+=len(rows)
            yield from rows
            link=get(doc,s['next_link']); cursor=get(doc,s['cursor']); total=get(doc,s['total'])
            if link or cursor:
                val=link or cursor
                if not isinstance(val,str) or val in seen:raise RuntimeError('Sysdig pagination invalide ou répétée.')
                seen.add(val)
                if link or val.startswith(('/', 'https://')):path=val;params=None
                else:path=PREFIX+'runtime-results';params={s['page_size_param']:size,s['cursor_param']:val}
                continue
            if get(doc,s['has_more']) is True:raise RuntimeError('Sysdig page suivante annoncée sans curseur reconnu.')
            if isinstance(total,int):
                if count<total:raise RuntimeError('Sysdig pagination incomplète.')
                return
            if isinstance(doc,dict) and (len(rows)<size):return
            if not rows:return
            raise RuntimeError('Sysdig fin de pagination non confirmée ; configurer le schéma.')
        raise RuntimeError('Sysdig limite de pagination atteinte.')
    def inventory(self):
        s=self.schema; assets={}; defs={}; cache={}
        for row in self.rows():
            rid=scalar(get(row,s['result_id'])); aid=scalar(get(row,s['asset_id'])); kind=scalar(get(row,s['asset_type']))
            if not rid or not aid or not kind:raise RuntimeError('Sysdig identifiant stable de ressource/type/résultat manquant : configurer le mapping JSON (ne pas utiliser un ID de scan comme ID asset).')
            key=kind.lower()+':'+aid
            if rid not in cache:
                doc=self.fetch(PREFIX+'results/'+quote(rid,safe=''))
                findings=get(doc,s['findings']); total=get(doc,s['finding_total'])
                if not isinstance(findings,list) or (isinstance(total,int) and total>len(findings)) or get(doc,s['cursor']) or get(doc,s['next_link']):raise RuntimeError('Sysdig findings incomplets ou structure non reconnue.')
                vids=set()
                for v in findings:
                    vid=scalar(get(v,s['vuln_id']))
                    if not vid:raise RuntimeError('Sysdig identifiant de vulnérabilité manquant.')
                    title=get(v,s['title']); category=get(v,s['category']); obsolete=get(v,s['obsolete']) is True
                    # Standard CVE identifiers are included unless explicitly flagged obsolete.
                    # Non-CVE identifiers without metadata remain indeterminate.
                    trusted=bool(re.fullmatch(r'CVE-\d{4}-\d{4,}',vid,re.I))
                    d={'id':vid,'title':'Obsolete software' if obsolete else title or vid,'categories':category if category is not None else ('CVE' if trusted else None),'published':None,'cvss_v3_score':get(v,s['score']),'cvss_v3_vector':'score supplied' if get(v,s['score']) is not None else None}
                    pub=timestamp(get(v,s['published']));d['published']=c.iso(pub) if pub else None
                    # Keep distinct vendor metadata variants; collapse repeated package findings by ID per asset below.
                    if vid in defs:
                        old=defs[vid]; dates=[x for x in (old['published'],d['published']) if x]; d['published']=min(dates) if dates else None
                        scores=[]
                        for score in (old['cvss_v3_score'],d['cvss_v3_score']):
                            try:
                                n=float(score)
                                if 0<=n<=10:scores.append(n)
                            except (ValueError,TypeError):pass
                        d['cvss_v3_score']=max(scores) if scores else None
                        d['title']=' '.join(dict.fromkeys([str(old['title']),str(d['title'])])) if old['title']!=d['title'] else d['title']
                        if old['categories'] is not None:d['categories']=str(old['categories']) if d['categories'] is None else str(old['categories']) if old['categories']==d['categories'] else str(old['categories'])+' '+str(d['categories'])
                    defs[vid]=d;vids.add(vid)
                cache[rid]=(timestamp(get(doc,s['detail_assessed'])),vids)
            dt,vids=cache[rid]; dt=timestamp(get(row,s['assessed'])) or dt
            if key in assets:
                old_dt,old_vids=assets[key]; dt=max([x for x in (dt,old_dt) if x],default=None);vids=vids|old_vids
            assets[key]=(dt,set(vids))
        return assets,defs

def collect(path=DB):
    with Sysdig(os.getenv('SYSDIG_API_TOKEN')) as api: assets,defs=api.inventory()
    if not assets and os.getenv('SYSDIG_ALLOW_EMPTY')!='1':raise RuntimeError('Sysdig inventaire vide : vérifier les droits et le périmètre.')
    t=c.now(); metrics,obs=c.aggregate(assets,defs,t)
    c.save_snapshot(t,'live',metrics,obs,path)
    return metrics
