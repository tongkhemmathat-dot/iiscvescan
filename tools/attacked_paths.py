"""List every attack-related path on a host from its collection (no execution of any content).
usage: python -I attacked_paths.py <collected_dir> <host> <out.csv>
Rows: compiled NemesIIS payloads / webshells in Temporary ASP.NET Files (with payload type read as text),
output files (o, e, nn.txt, o_*.txt), IIS entry URLs that succeeded (from nem.csv in facts if present).
"""
import csv, os, re, sys, glob

col, host, out = sys.argv[1], sys.argv[2], sys.argv[3]
P = lambda *a: os.path.join(col, *a)


def rows(rel):
    p = P(*rel.split('/'))
    return list(csv.DictReader(open(p, encoding='utf-8-sig', errors='replace'))) if os.path.exists(p) else []


off = 420
for r in rows('meta/host.csv'):
    if r['Key'] == 'UtcOffsetMinutes':
        off = int(r['Value'] or 420)


def utc(local):
    from datetime import datetime, timedelta
    try:
        return (datetime.strptime(local[:19], '%Y-%m-%dT%H:%M:%S') - timedelta(minutes=off)).strftime('%Y-%m-%d %H:%M:%S')
    except Exception:
        return ''


cmap = {r['Source'].lower(): P(*r['Copy'].replace('\\', '/').split('/')) for r in rows('tempaspnet/content_map.csv')}
TYPES = [('machineKey-theft', r'machineKey'), ('webshell(CompileAssemblyFromSource)', r'CompileAssemblyFromSource'),
         ('assembly-load-from-url', r'Assembly\.?Load|DownloadData'), ('powershell(X-C)', r'"?powershell"?'),
         ('cmd(X-C)', r'ProcessStartInfo|Process\.Start'), ('cmd(WScript.Shell c=)', r'WScript\.Shell'),
         ('read-output(o/e/nn.txt)', r'WriteFile|nn\.txt'), ('read-file', r'ReadAllText'), ('write-file', r'WriteAllBytes'),
         ('probe/marker', r'NEMESIIS|X-Marker|X-NemesIIS|X-VulTriggered|RCE:')]


def classify(path):
    try:
        b = open(path, 'rb').read()
    except OSError:
        return ''
    t = b.decode('latin-1') + b.decode('utf-16-le', 'ignore')
    found = [n for n, rx in TYPES if re.search(rx, t, re.I)]
    return ';'.join(found)


res = []
for r in rows('tempaspnet/files.csv'):
    p = r['Path']
    if not re.search(r'(?i)\\Temporary ASP\.NET Files\\root\\', p) or not re.search(r'(?i)\.(dll|compiled)$', p):
        continue
    name = os.path.basename(p)
    kind = 'webshell-compiled' if not re.search(r'(?i)default\.aspx', name) and re.search(r'(?i)\.aspx\.', name) else 'nemesiis-compiled-payload'
    vpath = ''
    m = re.match(r'(?i)(?:App_Web_)?([0-9a-z_]+\.aspx)', name)
    if kind == 'webshell-compiled' and m:
        vpath = '/' + m.group(1)
    cp = cmap.get(p.lower(), '')
    res.append(dict(host=host, category=kind, path=p, url_path=vpath, created_local=r['Created'], created_utc=utc(r['Created']),
                    size=r['Size'], sha256=r.get('SHA256', ''), payload_type=classify(cp) if cp else '(not copied)'))
OUTF = re.compile(r'(?i)\\(Windows\\Temp|temp)\\(o|e|nn\.txt|o_\w{6}\.txt)$')
seen = set()
for src in ('files/changed.csv', 'files/locations.csv'):
    for r in rows(src):
        if OUTF.search(r['Path']) and r['Path'] not in seen:
            seen.add(r['Path'])
            res.append(dict(host=host, category='command-output-file', path=r['Path'], url_path='', created_local=r.get('Created', ''),
                            created_utc=utc(r.get('Created', '')), size=r.get('Size', ''), sha256=r.get('SHA256', ''),
                            payload_type='modified ' + r.get('Modified', '')))
for nem in glob.glob(os.path.join(os.path.dirname(os.path.dirname(col)), '..', '..', 'facts', host, '*', 'nem.csv')):
    for r in csv.DictReader(open(nem, encoding='utf-8')):
        if r['status'] in ('200', '500'):
            res.append(dict(host=host, category='iis-exploit-request', path='WinSxS ' + r['winsxs'] + ' default.aspx', url_path='',
                            created_local='', created_utc=r['date'] + ' ' + r['time'], size=r['tt'] + 'ms', sha256=r['cip'],
                            payload_type=r['status'] + ' ' + r['payload'][:160]))
res.sort(key=lambda x: (x['category'], x['created_utc']))
exists = os.path.exists(out)
with open(out, 'a', newline='', encoding='utf-8-sig') as f:
    w = csv.DictWriter(f, fieldnames=list(res[0].keys()) if res else ['host'])
    if not exists:
        w.writeheader()
    w.writerows(res)
from collections import Counter
print(host, Counter(x['category'] for x in res), Counter(t for x in res if x['category'] != 'iis-exploit-request' for t in x['payload_type'].split(';')))
