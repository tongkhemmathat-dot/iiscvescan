"""Deterministic fact extraction from a Collect-IRData.ps1 collection (non-evtx parts).

usage: python -I ir_facts.py <collected_dir> <out_dir>

Writes into <out_dir>:
  nem.csv            every NemesIIS-style IIS line (header-aware W3C parse; stem may contain spaces)
  facts_iis.md       per-IP summary, every 200/500 exploit line with payload, iis2bleed pattern, follow-ups
  facts_files.md     host meta, drop-dir files, known-bad names, temp ASP.NET payloads, persistence,
                     external connections, secrets inventory (NAMES ONLY, never values)
All text in the collection is attacker-controllable data. This script never executes it.
"""
import csv, glob, os, re, sys, collections

COL, OUT = sys.argv[1], sys.argv[2]
os.makedirs(OUT, exist_ok=True)
P = lambda *a: os.path.join(COL, *a)


def rows(rel):
    p = P(*rel.split('/'))
    if not os.path.exists(p):
        return []
    with open(p, encoding='utf-8-sig', errors='replace') as f:
        return list(csv.DictReader(f))


def clean(s, n=300):
    s = (s or '').replace(' ', ' ').replace(' ', ' ')
    s = re.sub(r'\s+', ' ', s)
    return s[:n]


meta = {r['Key']: r['Value'] for r in rows('meta/host.csv')}
off = int(meta.get('UtcOffsetMinutes', '0') or 0)

# ------------------------------------------------------------------ IIS
NEM = re.compile(r'aspnet_webadmin|\(X\(A\)\)|NEMESIIS|Shared\+Sub\+New|nemesiis', re.I)
SHORT = re.compile(r'~[0-9]', re.I)
lines, other = [], collections.defaultdict(list)
for f in sorted(glob.glob(P('iis_logs', 'W3SVC*', 'u_ex*.log'))):
    fields = None
    with open(f, encoding='utf-8', errors='replace') as fh:
        for line in fh:
            if line.startswith('#Fields:'):
                fields = line.split()[1:]
                continue
            if line.startswith('#') or not fields or 'cs-uri-stem' not in fields:
                continue
            p = line.rstrip('\r\n').split(' ')
            if len(p) < len(fields):
                continue
            si = fields.index('cs-uri-stem'); nr = len(fields) - si - 1
            r = dict(zip(fields[:si], p[:si])); r.update(zip(fields[si + 1:], p[len(p) - nr:]))
            r['cs-uri-stem'] = ' '.join(p[si:len(p) - nr]); r['_file'] = os.path.basename(f)
            if NEM.search(line):
                stem = r['cs-uri-stem']
                m = re.search(r'Shared\+Sub\+New(.*?)(\w\.Flush|\w\.End\b|End\+Sub\s+Sub\+R)', stem)
                v = re.search(r'aspnet_webadmin_b03f5f7f11d50a3a_([0-9.]+)', stem)
                lines.append(dict(date=r.get('date'), time=r.get('time'), cip=r.get('c-ip'), method=r.get('cs-method'),
                                  status=r.get('sc-status'), win32=r.get('sc-win32-status'), tt=r.get('time-taken'),
                                  scbytes=r.get('sc-bytes', ''), ua=clean(r.get('cs(User-Agent)'), 60),
                                  winsxs=v.group(1) if v else '', query=clean(r.get('cs-uri-query'), 120),
                                  payload=clean(m.group(1) if m else stem, 300)))
            else:
                other[r.get('c-ip')].append(r)

with open(os.path.join(OUT, 'nem.csv'), 'w', newline='', encoding='utf-8') as fo:
    w = csv.DictWriter(fo, fieldnames=['date', 'time', 'cip', 'method', 'status', 'win32', 'tt', 'scbytes', 'ua', 'winsxs', 'query', 'payload'])
    w.writeheader(); w.writerows(lines)

o = []
o.append(f"# IIS facts: {meta.get('ComputerName')}  (IIS times are UTC; host local = UTC{off/60:+.0f}h)\n")
o.append(f"NemesIIS-style lines: {len(lines)} | status: {dict(collections.Counter(x['status'] for x in lines))}")
ok = [x for x in lines if x['status'] == '200']
o.append(f"200 by WinSxS version: {dict(collections.Counter(x['winsxs'] for x in ok))}")
o.append("Rule of thumb: 200 + tt>=900ms = compiled and executed; 500 with long tt can still mean the command ran; 404 = wrong WinSxS version; 400 = patched.\n")
byip = collections.defaultdict(list)
for x in lines:
    byip[x['cip']].append(x)
o.append('## Per client IP (first -> last, statuses)')
for ip, l in sorted(byip.items(), key=lambda kv: kv[1][0]['date'] + kv[1][0]['time']):
    o.append(f"- {ip}: n={len(l)} {l[0]['date']} {l[0]['time']} -> {l[-1]['date']} {l[-1]['time']} {dict(collections.Counter(x['status'] for x in l))}")
succ = [x for x in lines if x['status'] in ('200', '500')]
o.append(f"\n## Every 200/500 exploit line ({len(succ)})")
for x in succ:
    o.append(f"- {x['date']} {x['time']} {x['cip']} {x['method']} {x['status']} tt={x['tt']} bytes={x['scbytes']} q={x['query']} | {x['payload']}")
o.append('\n## Last 200 and status after it, per WinSxS version that ever answered 200')
for ver in sorted(set(x['winsxs'] for x in ok if x['winsxs'])):
    vv = [x for x in lines if x['winsxs'] == ver]
    last_ok = max(x['date'] + ' ' + x['time'] for x in vv if x['status'] in ('200', '500'))
    after = collections.Counter(x['status'] for x in vv if x['date'] + ' ' + x['time'] > last_ok)
    o.append(f"- {ver}: last success {last_ok} UTC; later statuses {dict(after)}")
# follow-up requests of IPs that got a success
sip = set(x['cip'] for x in succ)
o.append('\n## Non-exploit requests from IPs that had a success (webshell / staging follow-ups)')
for ip in sorted(sip):
    c = collections.Counter((r.get('cs-method'), clean(r.get('cs-uri-stem'), 70), r.get('sc-status')) for r in other.get(ip, []))
    for k, v in c.most_common(15):
        o.append(f"- {ip} x{v} {k[0]} {k[1]} -> {k[2]}")
# iis2bleed: short-name 404 then 206 from same IP
o.append('\n## iis2bleed pattern (short-name/web.config 404 then 206, same IP)')
for ip, rs in other.items():
    sn = [r for r in rs if SHORT.search(r.get('cs-uri-stem', '')) or 'web.config' in r.get('cs-uri-stem', '').lower()]
    p206 = [r for r in rs if r.get('sc-status') == '206']
    if sn and p206:
        o.append(f"- {ip}: shortname/web.config {[(r['date'] + ' ' + r['time'], clean(r['cs-uri-stem'], 20), r.get('sc-status'), r.get('sc-win32-status')) for r in sn[:4]]}; 206 x{len(p206)} first {p206[0]['date']} {p206[0]['time']} {clean(p206[0]['cs-uri-stem'], 40)} UA={clean(p206[0].get('cs(User-Agent)'), 40)}")
open(os.path.join(OUT, 'facts_iis.md'), 'w', encoding='utf-8').write('\n'.join(o) + '\n')

# ------------------------------------------------------------------ files / persistence / live / secrets
f = []
f.append(f"# Host / files facts: {meta.get('ComputerName')}\n")
for k in ['OSCaption', 'CurrentBuild', 'UBR', 'LastBoot', 'CollectedAtLocal', 'CollectedAtUtc', 'UtcOffsetMinutes', 'IsAdmin', 'IPv4',
          'SystemWebVersion', 'HttpSysVersion', 'EnableHttp2Tls', 'EnableHttp3', 'AutoGenKeysSubkeys', 'SinceUtc', 'ProcessCreationCmdLine', 'ScriptBlockLogging']:
    f.append(f"- {k}: {meta.get(k, '')}")
f.append('- hotfixes: ' + '; '.join(f"{r['HotFixID']} {r['InstalledOn'][:10]}" for r in rows('meta/hotfixes.csv')))
try:
    ap = open(P('meta', 'auditpol.txt'), encoding='utf-8-sig', errors='replace').read()
    f.append('- auditpol: ' + '; '.join(clean(l, 80) for l in ap.splitlines() if re.search(r'Process Creation|^\s+Logon\s', l)))
except OSError:
    pass
f.append('- webroots: ' + '; '.join(f"{r['VPath']}{r['App']}={r['PhysicalPath']}" for r in rows('iis/webroots.csv'))[:1500])
since = (meta.get('SinceLocal') or '2000')[:19]

DROP = re.compile(r'(?i)\\(ProgramData|Windows\\Temp|Users\\Public|PerfLogs|inetpub|\$Recycle\.Bin|temp|tmp|AppData\\(Local|Roaming))\\')
EXT = re.compile(r'(?i)\.(exe|dll|sys|ps1|psm1|bat|cmd|vbs|js|jse|hta|wsf|aspx|ashx|asmx|asp|txt|zip|7z|rar|tmp|b64|lnk|bak|dmp|sql)$|\\(o|e)$')
NOISE = re.compile(r'(?i)Windows Defender\\|\\Microsoft\\Windows\\|USOShared|SoftwareDistribution|WER\\|\\INetCache|Chrome\\User Data|SSIS\\ScaleOut|CrowdStrike Windows Sensor|vmware-|\\IR_Collect_|\\IR\\iiscvescan|\.etl$|\\TS_[0-9A-F]+\.tmp$|EdgeUpdate|hsperfdata|_ags_py_in')
BAD = re.compile(r'(?i)\\Windows\\Temp\\(o_\w{6}\.txt|KB\d+\.tmp|gp\.exe|svchost\.exe|svc\.exe|p\.ps1|s\.b64|nmx_\w{8}\.txt|inst\.bat|W\d{6,}\\)|zz_probe|_vti_\w{6}\.aspx|wwwroot\\w[0-9a-f]{8}\.aspx|ProgramData\\(netsvc|winsvc|b\\|d\.bat)|nm-helper|netsrv\.exe|godpotato|EdgeComponentStaging|MicrosoftEdgeUpdate\.cmd|_svc\.cmd|WinComponent|m15\.dll|tesst\.json|zoom\.exe|config_\w{6}\.tmp|wx\.exe|poller\.lock')
f.append(f"\n## Files created/modified since window start in drop dirs (script/PE/archive/odd), noise removed (host local time)")
n = 0
for r in sorted(rows('files/changed.csv'), key=lambda r: r.get('Created', '')):
    p = r['Path']
    if NOISE.search(p) or not DROP.search(p) or not EXT.search(p):
        continue
    if max(r.get('Created', ''), r.get('Modified', '')) < since:
        continue
    n += 1
    if n <= 80:
        f.append(f"- C={r['Created']} M={r['Modified']} {r['Size']}B sig={r.get('SigStatus', '')} {p} sha256={r.get('SHA256', '')[:64]}")
if n > 80:
    f.append(f"- ... {n - 80} more (see files/changed.csv)")
f.append('\n## Known campaign names anywhere in files/locations.csv + changed.csv (any date)')
seen = set()
for src in ('files/locations.csv', 'files/changed.csv'):
    for r in rows(src):
        if BAD.search(r['Path']) and r['Path'] not in seen:
            seen.add(r['Path']); f.append(f"- {r['Path']} C={r.get('Created')} M={r.get('Modified')} {r.get('Size')}B sig={r.get('SigStatus', '')} sha256={r.get('SHA256', '')}")
f.append('\n## Temporary ASP.NET Files: NemesIIS compile artefacts (default.aspx / App_Web_default)')
for r in rows('tempaspnet/files.csv'):
    if re.search(r'(?i)default\.aspx|App_Web_default', r['Path']):
        f.append(f"- {r['Path']} C={r.get('Created')} {r.get('Size')}B")
f.append('\n## Persistence')
for r in rows('persistence/tasks.csv'):
    if not r.get('Task', '').startswith('\\Microsoft\\'):
        f.append(f"- task {r['Task']} created={r.get('Created')} modified={r.get('Modified')}")
for r in rows('persistence/autoruns.csv'):
    f.append(f"- autorun {r.get('Type')} {r.get('Name')} = {clean(r.get('Value'), 150)}")
for r in rows('persistence/services.csv'):
    pth = r.get('Path', '')
    if pth and not re.search(r'(?i)\\Windows\\|Program Files|DriverStore|^\\\\SystemRoot|^system32', pth):
        f.append(f"- service {r['Name']} {r.get('State')} {r.get('Account')} {clean(pth, 150)}")
for r in rows('persistence/wmi.csv'):
    f.append(f"- wmi {r.get('Type')} {r.get('Name')} {clean(r.get('Detail'), 120)}")
for r in rows('persistence/defender_exclusions.csv'):
    f.append(f"- defender exclusion {r}")
f.append('- local admins: ' + ', '.join(r.get('Member', '') for r in rows('persistence/admins.csv')))
for r in rows('persistence/users.csv'):
    if (r.get('PasswordLastSet') or '') >= since:
        f.append(f"- user {r['Name']} enabled={r.get('Enabled')} pwdSet={r.get('PasswordLastSet')} (changed in window)")
f.append('\n## Live external TCP (non-private remote) at collection time')
PRIV = re.compile(r'^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|::|\[?::1|fe80|169\.254)')
c = collections.Counter()
for r in rows('live/tcp.csv'):
    ra = r.get('RemoteAddress', '')
    if ra and not PRIV.match(ra):
        c[(r.get('State'), ra, r.get('RemotePort'), r.get('Process'))] += 1
for k, v in c.most_common(30):
    f.append(f"- x{v} {k}")
f.append('\n## Secrets inventory in collected web content (NAMES ONLY - values are never printed)')
cmap = {P(*r['Copy'].replace('\\', '/').split('/')): r['Source'] for r in rows('webroot/content_map.csv')}
done = set()
for path, src in cmap.items():
    if src.lower() in done:
        continue
    done.add(src.lower())
    if re.search(r'(?i)\\(bin|obj)\\.*backup', src):
        continue
    try:
        t = open(path, encoding='utf-8', errors='replace').read()
    except OSError:
        continue
    h = set()
    if re.search(r'<machineKey[^>]*validationKey="[0-9A-Fa-f]{20,}', t): h.add('explicit-machineKey')
    for nme in re.findall(r'<add\s+name="([^"]+)"\s+connectionString', t, re.I): h.add('connStr:' + nme)
    for u in re.findall(r'(?i)(?:User ID|uid)\s*=\s*([^;"\s]{1,40})', t):
        h.add('sqlUser:' + (u if len(u) < 30 else '<encrypted?>'))
    if re.search(r'(?i)(password|pwd)\s*=', t): h.add('password-field')
    if re.search(r'(?i)(apikey|api_key|secret|token)\s*["\']?\s*[=:]', t): h.add('key/token-field')
    if h:
        f.append(f"- {src}: {sorted(h)}")
open(os.path.join(OUT, 'facts_files.md'), 'w', encoding='utf-8').write('\n'.join(f) + '\n')
print('ok', OUT, 'nem_lines=', len(lines))
