#!/usr/bin/env python3
"""Local validation for task-5 detection rules: YARA compile/scan, Sigma YAML structure, Suricata structure."""
import glob, os, re, sys
import yaml
import yara

ROOT = os.path.dirname(os.path.abspath(__file__))
WS = os.path.dirname(os.path.dirname(ROOT))
errors = []

# ---- YARA ----
yaras = sorted(glob.glob(os.path.join(ROOT, 'yara', '*.yar')))
rules = {}
for y in yaras:
    try:
        rules[os.path.basename(y)] = yara.compile(filepath=y)
        print('[OK] YARA compiled:', os.path.basename(y))
    except Exception as e:
        errors.append('YARA compile %s: %s' % (y, e))

expected = {
    'weifile.html': 'DarkSword_OEKI_weifile_2026_11_05',
    'frame.html': 'DarkSword_OEKI_frame_2026_09_25',
    'rce_loader.js': 'DarkSword_OEKI_rce_loader_2026_10_14',
    'pe_worker.js': 'DarkSword_OEKI_pe_worker_2026_12_23',
    'sbx0_main_18.4.js': 'DarkSword_OEKI_sbx0_main_18_4_2026_09_25',
    'sbx1_main.js': 'DarkSword_OEKI_sbx1_main_2026_10_02',
    'weifile_index.js': 'DarkSword_OEKI_index_lt18_2026_09_25',
}
base = os.path.join(WS, '3', 'evidence', 'payloads', 'tf_dzhkfz_cn')
for fn, rulename in expected.items():
    p = os.path.join(base, fn)
    if not os.path.exists(p):
        errors.append('missing sample %s' % p); continue
    matched = [m.rule for c in rules.values() for m in c.match(p)]
    if rulename not in matched:
        errors.append('expected %s on %s, got %s' % (rulename, fn, matched))
    else:
        print('[OK] YARA matched:', fn, '->', rulename)
str_rule = rules['oe_ki_payload_strings.yar']
readme = os.path.join(WS, 'README.md')
if os.path.exists(readme) and [m.rule for m in str_rule.match(readme)]:
    errors.append('string YARA false-positive on README.md')
else:
    print('[OK] YARA string rules: no match on README.md')

# ---- Sigma ----
req = ['title','id','status','description','author','date','logsource','detection','falsepositives','level','tags']
for f in sorted(glob.glob(os.path.join(ROOT, 'sigma', '*.yml'))):
    try:
        docs = [d for d in yaml.safe_load_all(open(f)) if d]
    except Exception as e:
        errors.append('Sigma YAML %s: %s' % (f, e)); continue
    for i, d in enumerate(docs):
        miss = [k for k in req if k not in d]
        if miss: errors.append('Sigma %s doc %d missing %s' % (f, i, miss))
        det = d.get('detection', {})
        cond = str(det.get('condition', ''))
        for sel in set(re.findall(r'selection_[a-z0-9_]+', cond)):
            if sel not in det: errors.append('Sigma %s doc %d condition references missing %s' % (f, i, sel))
    print('[OK] Sigma parsed:', os.path.basename(f), 'rules=%d' % len(docs))

# ---- Suricata (structural; no suricata binary installed) ----
sids = {}
for f in sorted(glob.glob(os.path.join(ROOT, 'suricata', '*.rules'))):
    n = 0
    for ln, line in enumerate(open(f), 1):
        line = line.strip()
        if not line or line.startswith('#'): continue
        n += 1
        if not line.startswith('alert '):
            errors.append('Suricata %s:%d does not start with alert' % (f, ln)); continue
        # quote balance
        if line.count('"') % 2 != 0:
            errors.append('Suricata %s:%d unbalanced quotes' % (f, ln))
        # parenthesis balance outside quotes
        depth = 0; inq = False; esc = False
        for ch in line:
            if inq:
                if esc: esc = False
                elif ch == '\\': esc = True
                elif ch == '"': inq = False
            else:
                if ch == '"': inq = True
                elif ch == '(': depth += 1
                elif ch == ')': depth -= 1
        if depth != 0: errors.append('Suricata %s:%d unbalanced parentheses (%d)' % (f, ln, depth))
        m = re.search(r'\bsid:(\d+);', line)
        if not m: errors.append('Suricata %s:%d missing sid' % (f, ln))
        else:
            sid = m.group(1)
            if sid in sids: errors.append('Suricata duplicate sid %s (%s and %s)' % (sid, sids[sid], f))
            sids[sid] = f
        for kw in ['msg:', 'classtype:', 'rev:']:
            if kw not in line: errors.append('Suricata %s:%d missing %s' % (f, ln, kw))
        # compile each pcre regex with Python re (approximation)
        for pm in re.finditer(r'pcre:"/(.*?)/([a-zA-Z]*)";', line):
            pat, flags = pm.group(1), pm.group(2)
            pyflags = re.I if 'i' in flags else 0
            try:
                re.compile(pat.replace('\\/', '/'), pyflags)
            except Exception as e:
                errors.append('Suricata %s:%d pcre compile: %s (%s)' % (f, ln, e, pat))
    print('[OK] Suricata parsed:', os.path.basename(f), 'rules=%d' % n)
print('Suricata total unique SIDs:', len(sids))

if errors:
    print('\nERRORS (%d):' % len(errors))
    for e in errors: print(' -', e)
    sys.exit(1)
print('\nALL VALIDATIONS PASSED')
