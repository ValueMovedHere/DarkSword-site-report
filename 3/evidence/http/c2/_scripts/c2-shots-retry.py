"""Retry screenshots: MinIO Console pages (plain HTTP :9001) and GVA without resolver restriction."""
import datetime, hashlib, json, os, re, shutil, subprocess, time

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', '..', '..', '..'))
OUTDIR = os.path.join(ROOT, '3', 'evidence', 'screenshots', 'c2-backend')
HOMEDIR = os.path.join(SCRIPT_DIR, '_home')

TARGETS = [
    ('backend-file-sh-a-hsykfz-console', 'http://file-sh-a.hsykfz.cn:9001/', 'file-sh-a.hsykfz.cn', 8000),
    ('backend-file-sh-a-shebvb-console', 'http://file-sh-a.shebvb.cn:9001/', 'file-sh-a.shebvb.cn', 8000),
    ('backend-admin-main-hsykfz-unrestricted', 'https://admin-main.hsykfz.cn/', None, 9000),
]

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

env = dict(os.environ)
env['HOME'] = HOMEDIR
env['XDG_CONFIG_HOME'] = os.path.join(HOMEDIR, '.config')
env['XDG_CACHE_HOME'] = os.path.join(HOMEDIR, '.cache')
mpath = os.path.join(OUTDIR, 'c2-backend-screenshots-2026-12-25.json')
manifest = json.load(open(mpath))

for alias, url, allowed_host, vtb in TARGETS:
    time.sleep(1.3)
    started = utcnow()
    prof = os.path.join(HOMEDIR, 'prof-' + alias)
    shutil.rmtree(prof, ignore_errors=True); os.makedirs(prof, exist_ok=True)
    png = os.path.join(OUTDIR, alias + '.png')
    dompath = os.path.join(OUTDIR, alias + '.dom.html')
    errpath = os.path.join(OUTDIR, alias + '.chromium-stderr.txt')
    cmd = ['chromium', '--headless=new', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
           '--hide-scrollbars', '--no-first-run', '--disable-background-networking', '--disable-sync',
           '--disable-default-apps', '--disable-extensions', '--disable-component-update',
           '--ignore-certificate-errors', '--user-data-dir=' + prof, '--window-size=1365,900',
           '--virtual-time-budget=' + str(vtb), '--screenshot=' + png, '--dump-dom', url]
    if allowed_host:
        cmd[1:1] = ['--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE ' + allowed_host]
    t0 = time.time()
    try:
        p = subprocess.run(cmd, capture_output=True, timeout=55, env=env)
        rc, dom, err = p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        rc, dom, err = 'timeout', e.stdout or b'', e.stderr or b''
    took = round(time.time() - t0, 2)
    open(dompath, 'wb').write(dom); open(errpath, 'wb').write(err)
    title = None
    m = re.search(rb'<title[^>]*>(.*?)</title>', dom, re.S | re.I)
    if m: title = m.group(1).decode('utf-8', 'replace').strip()
    rec = {'alias': alias, 'url': url, 'started_utc': started, 'ended_utc': utcnow(), 'seconds': took, 'chromium_rc': rc,
           'png_path': os.path.relpath(png, ROOT), 'dom_path': os.path.relpath(dompath, ROOT),
           'png_bytes': os.path.getsize(png) if os.path.exists(png) else 0,
           'png_sha256': hashlib.sha256(open(png, 'rb').read()).hexdigest() if os.path.exists(png) else None,
           'dom_bytes': len(dom), 'dom_title': title, 'chromium_stderr_tail': err.decode('utf-8', 'replace').strip()[-400:]}
    manifest['pages'].append(rec)
    manifest['collected_end_utc'] = utcnow()
    json.dump(manifest, open(mpath, 'w'), indent=1)
    print(alias, 'rc=', rc, 't=', took, 'png=', rec['png_bytes'], 'title=', title, flush=True)
    shutil.rmtree(prof, ignore_errors=True)
print('DONE')
