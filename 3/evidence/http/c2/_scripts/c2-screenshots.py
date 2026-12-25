"""Render login/root pages with headless Chromium CLI and save screenshots + post-JS DOM."""
import datetime, hashlib, json, os, re, shutil, subprocess, time, random

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', '..', '..', '..'))
OUTDIR = os.path.join(ROOT, '3', 'evidence', 'screenshots', 'c2-backend')
HOMEDIR = os.path.join(SCRIPT_DIR, '_home')
os.makedirs(OUTDIR, exist_ok=True)
os.makedirs(HOMEDIR, exist_ok=True)

TARGETS = [
    ('c2-asfdgf-login', 'https://asfdgf.kjd-ptd.com/adm/login', 'asfdgf.kjd-ptd.com', 7000),
    ('c2-asfdgf-root', 'https://asfdgf.kjd-ptd.com/', 'asfdgf.kjd-ptd.com', 7000),
    ('c2-37ole-root-decoy', 'https://37ole7no82xtgse.icu/', None, 5000),
    ('c2-ip-3.0.239.81-http', 'http://3.0.239.81/', '3.0.239.81', 4000),
    ('backend-admin-main-hsykfz', 'https://admin-main.hsykfz.cn/', 'admin-main.hsykfz.cn', 9000),
    ('backend-back-main-hsykfz', 'https://back-main.hsykfz.cn/', 'back-main.hsykfz.cn', 5000),
    ('backend-admin-sh-a-hsykfz', 'https://admin-sh-a.hsykfz.cn/', 'admin-sh-a.hsykfz.cn', 9000),
    ('backend-back-sh-a-hsykfz', 'https://back-sh-a.hsykfz.cn/', 'back-sh-a.hsykfz.cn', 5000),
    ('backend-file-sh-a-hsykfz', 'https://file-sh-a.hsykfz.cn/', 'file-sh-a.hsykfz.cn', 8000),
    ('backend-sgx-hsykfz', 'https://sgx.hsykfz.cn/', 'sgx.hsykfz.cn', 5000),
    ('backend-admin-main-shebvb', 'https://admin-main.shebvb.cn/', 'admin-main.shebvb.cn', 9000),
    ('backend-back-main-shebvb', 'https://back-main.shebvb.cn/', 'back-main.shebvb.cn', 5000),
    ('backend-admin-sh-a-shebvb', 'https://admin-sh-a.shebvb.cn/', 'admin-sh-a.shebvb.cn', 9000),
    ('backend-back-sh-a-shebvb', 'https://back-sh-a.shebvb.cn/', 'back-sh-a.shebvb.cn', 5000),
    ('backend-file-sh-a-shebvb', 'https://file-sh-a.shebvb.cn/', 'file-sh-a.shebvb.cn', 8000),
    ('backend-sqcdn-wewrt', 'https://sqcdn.wewrt.top/', 'sqcdn.wewrt.top', 5000),
    ('legacy-beian-ajhsftee', 'https://beian.ajhsftee.top/', 'beian.ajhsftee.top', 7000),
    ('legacy-ip-95.40.1.80', 'https://95.40.1.80/', '95.40.1.80', 7000),
]

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

env = dict(os.environ)
env['HOME'] = HOMEDIR
env['XDG_CONFIG_HOME'] = os.path.join(HOMEDIR, '.config')
env['XDG_CACHE_HOME'] = os.path.join(HOMEDIR, '.cache')

manifest = {'collected_start_utc': utcnow(), 'tool': 'Chromium 156.0.8078.149 headless CLI (--headless=new --screenshot --dump-dom) with --ignore-certificate-errors',
            'notes': 'Page rendering executes page JavaScript; no forms were filled or submitted. For backend pages, external hosts resolve to NOTFOUND via --host-resolver-rules to avoid third-party requests; for the C2 root decoy (redirect to baidu) no resolver restriction was applied so the final decoy page could be captured.', 'pages': []}

for alias, url, allowed_host, vtb in TARGETS:
    time.sleep(1.3 + random.random() * 0.6)
    started = utcnow()
    prof = os.path.join(HOMEDIR, 'prof-' + alias)
    shutil.rmtree(prof, ignore_errors=True)
    os.makedirs(prof, exist_ok=True)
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
        rc = p.returncode
        dom = p.stdout
        err = p.stderr
    except subprocess.TimeoutExpired as e:
        rc = 'timeout'
        dom = e.stdout or b''
        err = e.stderr or b''
    took = round(time.time() - t0, 2)
    ended = utcnow()
    open(dompath, 'wb').write(dom)
    open(errpath, 'wb').write(err)
    title = None
    m = re.search(rb'<title[^>]*>(.*?)</title>', dom, re.S | re.I)
    if m:
        title = m.group(1).decode('utf-8', 'replace').strip()
    rec = {'alias': alias, 'url': url, 'started_utc': started, 'ended_utc': ended, 'seconds': took, 'chromium_rc': rc,
           'png_path': os.path.relpath(png, ROOT), 'dom_path': os.path.relpath(dompath, ROOT),
           'png_bytes': os.path.getsize(png) if os.path.exists(png) else 0,
           'png_sha256': hashlib.sha256(open(png, 'rb').read()).hexdigest() if os.path.exists(png) else None,
           'dom_bytes': len(dom), 'dom_title': title, 'chromium_stderr_tail': err.decode('utf-8', 'replace').strip()[-400:]}
    manifest['pages'].append(rec)
    print(alias, 'rc=', rc, 't=', took, 'png=', rec['png_bytes'], 'title=', title, flush=True)
    with open(os.path.join(OUTDIR, 'c2-backend-screenshots-2026-12-25.json'), 'w') as f:
        json.dump(manifest, f, indent=1)
    shutil.rmtree(prof, ignore_errors=True)

manifest['collected_end_utc'] = utcnow()
with open(os.path.join(OUTDIR, 'c2-backend-screenshots-2026-12-25.json'), 'w') as f:
    json.dump(manifest, f, indent=1)
print('DONE', manifest['collected_end_utc'])
