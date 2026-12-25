#!/usr/bin/env python3
"""Headless Chromium screenshots of key lure/landing pages (task-3).

Chain/C2/shell hosts are null-routed via --host-resolver-rules so that the
hidden iframe and downstream exploit chain are NOT loaded while rendering the
lure pages. Third-party analytics/ad scripts belonging to the landing pages may
still run as part of normal page rendering.
"""
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C

SHOT_DIR = C.SHOTS
WORK = C.WORK / 'chrome-home'
BLOCKED_MAP = ','.join([
    'MAP tf.dzhkfz.cn ~NOTFOUND', 'MAP ttfs.wtyubz.top ~NOTFOUND',
    'MAP *.dzhkfz.cn ~NOTFOUND', 'MAP *.wtyubz.top ~NOTFOUND',
    'MAP 37ole7no82xtgse.icu ~NOTFOUND', 'MAP ryh0o60i5lem3xs.icu ~NOTFOUND',
    'MAP kjd-ptd.com ~NOTFOUND', 'MAP *.kjd-ptd.com ~NOTFOUND',
    'MAP hsykfz.cn ~NOTFOUND', 'MAP *.hsykfz.cn ~NOTFOUND',
    'MAP shebvb.cn ~NOTFOUND', 'MAP *.shebvb.cn ~NOTFOUND',
    'MAP zxcmnbd.top ~NOTFOUND', 'MAP *.zxcmnbd.top ~NOTFOUND',
    'MAP wewrt.top ~NOTFOUND', 'MAP *.wewrt.top ~NOTFOUND',
    'MAP ajhsftee.top ~NOTFOUND', 'MAP *.ajhsftee.top ~NOTFOUND',
    'MAP sddfgth.top ~NOTFOUND', 'MAP *.sddfgth.top ~NOTFOUND',
])

TARGETS = [
    ('gepvh_49646_video', 'https://gepvh.com/49646/video.html', 'gepvh.com 49646 video landing page'),
    ('99re_me', 'https://99re.me/', '99re.me root landing'),
    ('zgg77_com', 'https://zgg77.com/', 'zgg77.com root (redirects to www.zgg77.com)'),
    ('99vv89_com', 'https://99vv89.com/', '99vv89.com root landing'),
    ('99vv82_com', 'https://www.99vv82.com/', 'www.99vv82.com root landing'),
    ('qyul30_com', 'https://qyul30.com/', 'qyul30.com root landing'),
    ('99jj16_com', 'https://99jj16.com/', '99jj16.com root landing'),
    ('qyl0016_com', 'https://qyl0016.com/', 'qyl0016.com root landing'),
]


def png_dims(path):
    with open(path, 'rb') as f:
        head = f.read(24)
    if head[:8] == b'\x89PNG\r\n\x1a\n':
        w, h = struct.unpack('>II', head[16:24])
        return w, h
    return None, None


def main():
    SHOT_DIR.mkdir(parents=True, exist_ok=True)
    (WORK / 'home').mkdir(parents=True, exist_ok=True)
    (WORK / 'config').mkdir(parents=True, exist_ok=True)
    (WORK / 'cache').mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env['HOME'] = str(WORK / 'home')
    env['XDG_CONFIG_HOME'] = str(WORK / 'config')
    env['XDG_CACHE_HOME'] = str(WORK / 'cache')
    results = []
    for tag, url, desc in TARGETS:
        prof = WORK / 'profiles' / tag
        if prof.exists():
            shutil.rmtree(prof, ignore_errors=True)
        prof.mkdir(parents=True, exist_ok=True)
        png = SHOT_DIR / f'{tag}.png'
        log = SHOT_DIR / f'{tag}.chromium.log'
        if png.exists(): png.unlink()
        args = [
            'chromium', '--headless', '--no-sandbox', '--disable-gpu', '--disable-dev-shm-usage',
            '--no-first-run', '--disable-extensions', '--disable-crash-reporter', '--disable-breakpad',
            '--disable-sync', '--disable-background-networking', '--disable-component-update',
            '--password-store=basic', '--use-mock-keychain', '--hide-scrollbars',
            '--window-size=390,844', '--force-device-scale-factor=1',
            '--user-agent=' + C.IPHONE_18_7,
            '--host-resolver-rules=' + BLOCKED_MAP,
            '--timeout=12000',
            '--user-data-dir=' + str(prof),
            '--screenshot=' + str(png),
            url,
        ]
        t0 = C.utc_now()
        tmono = time.monotonic()
        rc = None
        try:
            with open(log, 'wb') as lf:
                p = subprocess.run(args, stdout=lf, stderr=subprocess.STDOUT, timeout=40, env=env)
                rc = p.returncode
        except subprocess.TimeoutExpired:
            rc = 'TIMEOUT'
        elapsed = round(time.monotonic() - tmono, 2)
        t1 = C.utc_now()
        rec = {
            'tag': tag, 'url': url, 'description': desc,
            'timestamp_utc_start': t0, 'timestamp_utc_end': t1, 'elapsed_s': elapsed,
            'chromium_rc': rc, 'screenshot_file': str(png.relative_to(C.ROOT)) if png.exists() else None,
            'screenshot_sha256': C.sha256_file(png) if png.exists() else None,
            'screenshot_size': png.stat().st_size if png.exists() else None,
            'dimensions': list(png_dims(png)) if png.exists() else None,
            'log_file': str(log.relative_to(C.ROOT)),
            'log_tail': log.read_text(errors='replace').strip().splitlines()[-3:] if log.exists() else [],
            'flags': {'headless': True, 'window_size': '390x844', 'timeout_ms': 12000,
                      'user_agent': C.IPHONE_18_7, 'host_resolver_rules_blocked': BLOCKED_MAP},
            'opsec_note': 'Delivery/C2/shell hosts null-routed in Chromium so hidden iframe chain was not fetched/executed; landing page third-party scripts may have run during rendering.',
        }
        results.append(rec)
        C.jwrite(SHOT_DIR / 'screenshot-index.json', {'collected_utc': C.utc_now(), 'records': results})
        print(f"{tag}: rc={rc} elapsed={elapsed}s png={rec['screenshot_size']} dims={rec['dimensions']}", flush=True)
        shutil.rmtree(prof, ignore_errors=True)
        time.sleep(1.2)


if __name__ == '__main__':
    main()
