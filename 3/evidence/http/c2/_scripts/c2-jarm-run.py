"""Run canonical Salesforce JARM (jarm.py, fetched from raw.githubusercontent.com/salesforce/jarm) against hosts."""
import datetime, json, os, subprocess, sys, time, random

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(SCRIPT_DIR, '..', '..', '..', '..', '..'))
JARM = os.path.join(SCRIPT_DIR, 'c2-jarm.py')
OUTDIR = os.path.join(ROOT, '3', 'evidence', 'tls')

TARGETS = [
    ('c2', '37ole7no82xtgse.icu'), ('c2', 'ryh0o60i5lem3xs.icu'), ('c2', 'asfdgf.kjd-ptd.com'),
    ('c2', '3.0.239.81'),
    ('backend', 'admin-main.hsykfz.cn'), ('backend', 'back-main.hsykfz.cn'),
    ('backend', 'admin-sh-a.hsykfz.cn'), ('backend', 'back-sh-a.hsykfz.cn'), ('backend', 'file-sh-a.hsykfz.cn'),
    ('backend', 'sgx.hsykfz.cn'),
    ('backend', 'admin-main.shebvb.cn'), ('backend', 'back-main.shebvb.cn'),
    ('backend', 'admin-sh-a.shebvb.cn'), ('backend', 'back-sh-a.shebvb.cn'), ('backend', 'file-sh-a.shebvb.cn'),
    ('backend', 'sqcdn.wewrt.top'),
    ('backend', '119.13.90.233'), ('backend', '94.74.105.12'), ('backend', '119.13.125.119'),
    ('backend', '94.74.125.84'), ('backend', '18.162.152.59'),
    ('legacy', 'sddfgth.top'), ('legacy', 'xzt.sddfgth.top'), ('legacy', 'dkj84dkfgljf74.vip'),
    ('legacy', '99vv89.com'), ('legacy', '99re.me'),
    ('legacy', '156.225.81.133'), ('legacy', '64.32.9.195'), ('legacy', '170.178.180.235'),
    ('legacy', 'beian.ajhsftee.top'), ('legacy', '95.40.1.80'),
]

def utcnow():
    return datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%S.%fZ')

results = []
rawlog = open(os.path.join(OUTDIR, 'c2-jarm-run-log.txt'), 'w')
rawlog.write('# JARM run started ' + utcnow() + '; tool=' + JARM + ' (Salesforce canonical jarm.py)\n')
for grp, host in TARGETS:
    time.sleep(1.1 + random.random() * 0.6)
    started = utcnow()
    cmd = ['timeout', '30', 'python3', JARM, host, '-p', '443', '-j', '-v']
    p = subprocess.run(cmd, capture_output=True, timeout=40)
    stout = p.stdout.decode('utf-8', 'replace').strip()
    sterr = p.stderr.decode('utf-8', 'replace').strip()
    rawlog.write(f'\n===== {grp} {host} started={started} rc={p.returncode} =====\nSTDOUT: {stout}\nSTDERR: {sterr}\n')
    rawlog.flush()
    rec = {'group': grp, 'host': host, 'started_utc': started, 'ended_utc': utcnow(), 'rc': p.returncode, 'stdout': stout, 'stderr': sterr[:600]}
    try:
        line = [l for l in stout.splitlines() if l.strip().startswith('{')][-1]
        j = json.loads(line)
        rec['ip'] = j.get('ip'); rec['jarm'] = j.get('result'); rec['raw_jarm_probes'] = j.get('jarm')
    except Exception as e:
        rec['parse_error'] = str(e)
    results.append(rec)
    print(grp, host, rec.get('ip'), rec.get('jarm'), 'rc=', p.returncode, flush=True)

rawlog.close()
out = {'collected_start_utc': results[0]['started_utc'], 'collected_end_utc': utcnow(),
       'tool': 'Salesforce JARM jarm.py v1.0 (raw.githubusercontent.com/salesforce/jarm/master/jarm.py, sha256 ' + __import__('hashlib').sha256(open(JARM, 'rb').read()).hexdigest() + ')',
       'notes': 'Hostnames resolved by jarm.py; SNI is the target string. For IP targets SNI is the IP literal, so results represent that behaviour, not a no-SNI probe.',
       'results': results}
json.dump(out, open(os.path.join(OUTDIR, 'c2-jarm-2026-12-25.json'), 'w'), indent=1)
print('DONE')
