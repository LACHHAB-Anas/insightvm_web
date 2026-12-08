"""Read-only InsightVM reporting: daily collector and historical storage."""
from __future__ import annotations
import argparse
import calendar
import hashlib
import json
import logging
import os
import re
import sqlite3
from collections import Counter
from contextlib import closing
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / '.env')
DB = Path(os.getenv('DASHBOARD_DB', str(ROOT / 'data' / 'history.sqlite3')))
TZ = ZoneInfo('Europe/Paris')
UTC = timezone.utc
BASE = 'https://eu.api.insight.rapid7.com/vm/v4/integration'
SLA = 30
BANDS = ('Critique', 'Élevée', 'Moyenne', 'Faible', 'Nulle', 'Inconnue')
COLORS = dict(zip(BANDS, ['#b91c1c','#ea580c','#dca329','#38a169','#94a3b8','#64748b']))
DEFAULT_PATTERN = r'(?i)\bobsolete\b|\bobsolescence\b|\bend[\s_-]+of[\s_-]+(?:life|support)\b|\bunsupported\b|\beol\b'
PATTERN = os.getenv('OBSOLETE_REGEX', DEFAULT_PATTERN)
RULE = hashlib.sha256(('v1|'+PATTERN).encode()).hexdigest()[:12]
LOG = logging.getLogger('insightvm')


def now():
    return datetime.now(UTC)


def parse_dt(value):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
    except (ValueError, TypeError):
        return None


def iso(dt):
    return dt.astimezone(UTC).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def day(dt):
    return dt.astimezone(TZ).date().isoformat()


def date_floor(d):
    return datetime.combine(d, datetime.min.time(), TZ).astimezone(UTC)


def months_before(d, n):
    y, m = divmod(d.year * 12 + d.month - 1 - n, 12)
    return date(y, m + 1, min(d.day, calendar.monthrange(y, m + 1)[1]))


class Rapid7HTTPError(RuntimeError):
    def __init__(self, status, resource, page):
        self.status = status
        super().__init__(f'Rapid7 HTTP {status} ({resource}, page {page}). Vérifier droits, région et limites API.')


class Rapid7:
    def __init__(self, key):
        if not key or not key.strip():
            raise ValueError('RAPID7_API_KEY manquante dans .env')
        self.session = requests.Session()
        self.session.headers.update({'X-Api-Key': key.strip(), 'Accept': 'application/json'})
        retries = Retry(total=5, connect=5, read=3, status=5, backoff_factor=1.5,
                        status_forcelist=(429, 500, 502, 503, 504),
                        allowed_methods={'POST'}, respect_retry_after_header=True)
        self.session.mount('https://', HTTPAdapter(max_retries=retries))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.session.close()

    def pages(self, resource, *, size=100, params=None, body=None):
        """Use a fixed EU endpoint and cursor pagination, never follow arbitrary URLs."""
        page, cursor, seen_cursors, delivered = 0, None, set(), 0
        while True:
            query = dict(params or {}, size=size, page=page, sort='id,ASC')
            if cursor:
                query['cursor'] = cursor
            try:
                r = self.session.post(f'{BASE}/{resource}', params=query,
                                      json=body or {}, timeout=(15, 180), allow_redirects=False)
            except requests.RequestException:
                raise RuntimeError(f'Échec réseau Rapid7 ({resource}, page {page})') from None
            if r.status_code != 200:
                raise Rapid7HTTPError(r.status_code, resource, page)
            payload = r.json()
            rows = payload.get('data')
            if not isinstance(rows, list) or not isinstance(payload.get('metadata'), dict):
                raise RuntimeError('Format de pagination Rapid7 inattendu.')
            meta = payload['metadata']
            delivered += len(rows)
            if rows:
                yield from rows
            total = meta.get('totalResources')
            next_link = any(x.get('rel') == 'next' for x in payload.get('links', []))
            more = next_link or (isinstance(total, int) and delivered < total) or (
                isinstance(meta.get('totalPages'), int) and page + 1 < meta['totalPages'])
            if not more:
                if isinstance(total, int) and delivered != total:
                    raise RuntimeError('Pagination incohérente : total modifié pendant la collecte.')
                break
            if not rows:
                raise RuntimeError('Page vide avant la fin des résultats.')
            cursor = meta.get('cursor')
            if cursor:
                if cursor in seen_cursors:
                    raise RuntimeError('Curseur répété : collecte interrompue.')
                seen_cursors.add(cursor)
            elif (page + 1) * size >= 10000:
                raise RuntimeError('Curseur manquant au-delà de 10 000 résultats.')
            page += 1

    def inventory(self, as_of, mode):
        params = {'currentTime': iso(as_of), 'comparisonTime': iso(as_of - timedelta(days=1)),
                  'includeSame': 'true', 'includeUniqueIdentifiers': 'false'}
        assets = {}
        needed = set()
        for a in self.pages('assets', size=50, params=params):
            aid = a.get('id')
            if not isinstance(aid, str) or not aid or aid in assets:
                raise RuntimeError('Identifiant asset absent ou doublon dans la pagination.')
            assessed = parse_dt(a.get('last_assessed_for_vulnerabilities'))
            # Never substitute a discovery scan for a vulnerability assessment.
            if assessed and assessed > as_of:
                raise RuntimeError('Date d’évaluation postérieure au snapshot : historique non exploitable.')
            ids = set()
            total = a.get('total_vulnerabilities')
            raw_count = 0
            for key in ('new', 'same'):
                findings = a.get(key) or []
                if not isinstance(findings, list):
                    raise RuntimeError('Format de findings inconnu.')
                for f in findings:
                    vid = f.get('vulnerability_id')
                    if not isinstance(vid, str) or not vid:
                        raise RuntimeError('Finding sans identifiant de vulnérabilité.')
                    first = parse_dt(f.get('first_found'))
                    if first and first > as_of:
                        raise RuntimeError('Finding postérieur à la date historique demandée.')
                    ids.add(vid)
                    raw_count += 1
            if isinstance(total, int) and total > raw_count:
                raise RuntimeError('Le résumé de vulnérabilités dépasse les findings retournés : snapshot refusé.')
            if not ids and total is None and (a.get('assessed_for_vulnerabilities') or assessed):
                raise RuntimeError('Impossible de confirmer la complétude des findings.')
            assets[aid] = (assessed, ids)
            needed.update(ids)
        LOG.info('%s assets ; %s définitions nécessaires', len(assets), len(needed))
        definitions = {}
        if needed:
            # Request only definitions for observed IDs. Query syntax and escaping
            # are constrained; otherwise fall back to a full unfiltered catalogue.
            safe = all(re.fullmatch(r'[A-Za-z0-9_.:-]+', v) for v in needed)
            ordered = sorted(needed)
            queries = [{'vulnerability': 'id IN [' + ','.join("'" + v + "'" for v in ordered[i:i+100]) + ']'}
                       for i in range(0, len(ordered), 100)] if safe else [{}]
            def ingest(query):
                for v in self.pages('vulnerabilities', size=500, body=query):
                    vid = v.get('id')
                    if vid in needed:
                        definitions[vid] = {k: v.get(k) for k in ('id','title','categories','published','cvss_v3_score','cvss_v3_vector','cvss_v2_score')}
            try:
                for q in queries:
                    ingest(q)
            except Rapid7HTTPError as e:
                if e.status != 400 or not safe:
                    raise
                LOG.warning('Filtre IN refusé ; utilisation du catalogue complet.')
                definitions.clear()
                ingest({})
            if needed - definitions.keys():
                LOG.warning('%s définitions non trouvées ; classées indéterminées.', len(needed - definitions.keys()))
        return assets, definitions


def cvss(v):
    for key in ('cvss_v3_score', 'cvss_v2_score'):
        try:
            n = float(v.get(key))
        except (ValueError, TypeError):
            continue
        if not 0 <= n <= 10:
            continue
        if key == 'cvss_v3_score' and n == 0 and not v.get('cvss_v3_vector'):
            continue
        return ('Critique' if n >= 9 else 'Élevée' if n >= 7 else 'Moyenne' if n >= 4 else 'Faible' if n > 0 else 'Nulle')
    return 'Inconnue'


def aggregate(assets, definitions, as_of):
    """No hostnames, proof, ports or CVE-level data are persisted."""
    rx = re.compile(PATTERN, re.I)
    labels = {}
    for vid, v in definitions.items():
        categories = v.get('categories')
        obsolete = bool(rx.search(str(categories or '')) or rx.search(vid) or rx.search(str(v.get('title') or '')))
        published = parse_dt(v.get('published'))
        age = 'inconnues' if not published or published > as_of else ('anciennes' if published < as_of - timedelta(days=SLA) else 'récentes')
        # Missing category AND title prevents reliable classification.
        valid = obsolete or bool(categories is not None and v.get('title'))
        labels[vid] = (obsolete, valid, age, cvss(v))
    m = Counter({k: 0 for k in ('inventaire','évalués','évalués_30j','hors_sla','conformes_30j','hors_sla_30j','indéterminés_30j','stock','anciennes','récentes','inconnues','obsolescence','classification_inconnue','définitions_distinctes', *BANDS)})
    active = set()
    observations = []
    m['inventaire'] = len(assets)
    for aid, (assessed, ids) in assets.items():
        overdue = uncertain = False
        recent = bool(assessed and as_of - timedelta(days=SLA) <= assessed <= as_of)
        if assessed:
            m['évalués'] += 1
            observations.append((hashlib.sha256(aid.encode()).hexdigest(), iso(assessed), day(assessed)))
        if recent:
            m['évalués_30j'] += 1
        for vid in ids:
            obsolete, valid, age, band = labels.get(vid, (False, False, 'inconnues', 'Inconnue'))
            if obsolete:
                m['obsolescence'] += 1
                continue
            if not valid:
                m['classification_inconnue'] += 1
                uncertain = True
                continue
            m['stock'] += 1
            m[age] += 1
            m[band] += 1
            active.add(vid)
            overdue |= age == 'anciennes'
            uncertain |= age == 'inconnues'
        if overdue:
            m['hors_sla'] += 1
        if recent:
            m['hors_sla_30j' if overdue else 'indéterminés_30j' if uncertain else 'conformes_30j'] += 1
    m['définitions_distinctes'] = len(active)
    return dict(m), observations


def connect(path=DB):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, timeout=60)
    c.execute('PRAGMA foreign_keys=ON')
    c.execute('PRAGMA journal_mode=WAL')
    c.executescript('''CREATE TABLE IF NOT EXISTS snapshots (
        day TEXT PRIMARY KEY, taken_at TEXT NOT NULL, mode TEXT NOT NULL,
        rule TEXT NOT NULL, metrics TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS assessments (
        snapshot_day TEXT NOT NULL REFERENCES snapshots(day) ON DELETE CASCADE,
        asset_hash TEXT NOT NULL, assessed_at TEXT NOT NULL, assessed_day TEXT NOT NULL,
        PRIMARY KEY(snapshot_day, asset_hash));
        CREATE INDEX IF NOT EXISTS ix_assessed_day ON assessments(assessed_day, snapshot_day);''')
    return c


def save_snapshot(as_of, mode, metrics, observations, path=DB):
    d = day(as_of)
    with closing(connect(path)) as c, c:
        old = c.execute('SELECT mode,taken_at FROM snapshots WHERE day=?', (d,)).fetchone()
        if old and ((old[0] == 'live' and mode != 'live') or old[1] > iso(as_of)):
            return False
        c.execute('DELETE FROM snapshots WHERE day=?', (d,))
        c.execute('INSERT INTO snapshots VALUES (?,?,?,?,?)', (d, iso(as_of), mode, RULE, json.dumps(metrics, ensure_ascii=False)))
        c.executemany('INSERT INTO assessments VALUES (?,?,?,?)', ((d, *row) for row in observations))
    return True


def collect(as_of=None, mode='live', path=DB):
    as_of = as_of or now()
    with Rapid7(os.getenv('RAPID7_API_KEY')) as api:
        assets, definitions = api.inventory(as_of, mode)
        if not assets and os.getenv('ALLOW_EMPTY_INVENTORY') != '1':
            raise RuntimeError('Inventaire vide : vérifier les permissions. Aucun snapshot enregistré.')
        metrics, obs = aggregate(assets, definitions, as_of)
        save_snapshot(as_of, mode, metrics, obs, path)
    LOG.info('Snapshot %s (%s) : %s assets, %s findings hors obsolescence', day(as_of), mode, metrics['inventaire'], metrics['stock'])
    return metrics


def read_snapshots(start, end, path=DB):
    with closing(connect(path)) as c:
        rows = c.execute('SELECT day,taken_at,mode,rule,metrics FROM snapshots WHERE day BETWEEN ? AND ? ORDER BY day', (str(start), str(end))).fetchall()
    return [dict(jour=r[0], capture=r[1], source=r[2], règle=r[3], **json.loads(r[4])) for r in rows]


def coverage(start, end, *, path=DB, include_estimates=False):
    # Use only observations captured on or before the period end.
    # This avoids using today's inventory to manufacture historical scan events.
    with closing(connect(path)) as c:
        sources = "('live','historical_api')" if include_estimates else "('live')"
        present = c.execute(f'SELECT COUNT(*) FROM snapshots WHERE day BETWEEN ? AND ? AND mode IN {sources}', (str(start),str(end))).fetchone()[0]
        if not present:
            return None
        return c.execute(f'''SELECT COUNT(DISTINCT a.asset_hash) FROM assessments a
            JOIN snapshots s ON s.day=a.snapshot_day WHERE s.mode IN {sources}
            AND a.assessed_day BETWEEN ? AND ? AND a.snapshot_day <= ?''', (str(start), str(end), str(end))).fetchone()[0]


def demo(path, seed=42, base=120):
    """Synthetic snapshots in a separate database, never mixed with live data."""
    import random
    rng = random.Random(seed)
    today = now().astimezone(TZ).date()
    for offset in range(184, -1, -1):
        d = today - timedelta(days=offset)
        t = min(now(), date_floor(d + timedelta(days=1)) - timedelta(seconds=1))
        n = base + (184-offset)//7
        definitions = {f'example-{i}': {'title': 'Synthetic finding', 'categories': 'Example', 'published': iso(t-timedelta(days=i*3)), 'cvss_v3_score': (i%10)+0.1} for i in range(32)}
        definitions['example-obsolete'] = {'title':'Obsolete software', 'categories':'Obsolete Software'}
        assets = {f'demo-{i}': (t-timedelta(days=rng.randrange(0,45)), set(rng.sample(list(definitions), rng.randrange(0, 7)))) for i in range(n)}
        m, obs = aggregate(assets, definitions, t)
        save_snapshot(t,'live',m,obs,path)


def cli():
    parser=argparse.ArgumentParser(description='Collecteur KPI InsightVM Europe')
    parser.add_argument('--collect',action='store_true',help='Collecte du jour')
    parser.add_argument('--backfill-months',type=int,default=0,help='Tentative de reconstruction des fins de mois antérieures (indicative)')
    args=parser.parse_args()
    logging.basicConfig(level=logging.INFO,format='%(asctime)s %(levelname)s %(message)s')
    if args.collect:
        collect()
    if args.backfill_months:
        if not 1<=args.backfill_months<=12:
            parser.error('Choisir entre 1 et 12 mois.')
        today=now().astimezone(TZ).date()
        for i in range(args.backfill_months,0,-1):
            first=months_before(today.replace(day=1),i-1)
            t=date_floor(first)-timedelta(seconds=1)
            try:
                collect(t,'historical_api')
            except Exception as e:
                LOG.error('Historique %s indisponible : %s', day(t), e)
    if not args.collect and not args.backfill_months:
        parser.print_help()


