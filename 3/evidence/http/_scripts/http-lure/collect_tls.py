#!/usr/bin/env python3
"""TLS leaf/intermediate certificate capture + JA3S for lure/delivery hosts (task-3).

Live packet capture (tshark) was attempted but is not permitted for this user
(no CAP_NET_RAW; /usr/bin/dumpcap is not executable by uid 1000). JA3S is
therefore computed from the ServerHello parsed from `openssl s_client -trace`,
per the Salesforce JA3S specification: md5(SSLVersion,Cipher,SSLExtensions).
Only TLS handshakes are performed; no HTTP payload execution.
"""
import hashlib
import json
import re
import socket
import subprocess
import sys
import time
from datetime import timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import common as C

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.x509.oid import ExtensionOID, NameOID

TLS_HOSTS = [
    'gepvh.com', '99vv89.com', 'www.99vv82.com', 'qyul30.com', '99jj16.com',
    'qyl0016.com', '99re.me', 'zgg77.com',
    'tf.dzhkfz.cn', 'ttfs.wtyubz.top',
]

OUT = C.TLS_DIR
CERTS = OUT / 'certs'
HANDSHAKES = OUT / 'handshakes'


def utc_from_dt(dt):
    return dt.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def resolve_ipv4(host):
    addrs = []
    try:
        for info in socket.getaddrinfo(host, 443, family=socket.AF_INET, type=socket.SOCK_STREAM):
            ip = info[4][0]
            if ip not in addrs:
                addrs.append(ip)
    except Exception as e:
        return [], str(e)
    return addrs, None


def parse_server_hello(trace_text):
    """Extract ServerHello fields from openssl s_client -trace output."""
    lines = trace_text.splitlines()
    start = None
    for i, ln in enumerate(lines):
        if re.match(r'^\s+ServerHello, Length=\d+', ln):
            start = i
            break
    if start is None:
        return {'error': 'ServerHello not found in trace'}
    block = []
    for ln in lines[start:start + 80]:
        block.append(ln)
        if ln.startswith('Received TLS Record') and len(block) > 2:
            break
    text = '\n'.join(block)
    mv = re.search(r'server_version=0x([0-9a-fA-F]+)', text)
    mc = re.search(r'cipher_suite \{0x([0-9a-fA-F]{2}), 0x([0-9a-fA-F]{2})\}', text)
    exts = []
    ext_names = []
    for ln in block:
        m = re.match(r'^        extension_type=([A-Za-z0-9_]+)\((\d+)\), length=', ln)
        if m:
            eid = int(m.group(2))
            if (eid & 0x0f0f) == 0x0a0a:  # exclude GREASE
                continue
            exts.append(eid)
            ext_names.append(m.group(1))
    rec = {
        'trace_lines': block[:40],
        'server_version_hex': ('0x' + mv.group(1)) if mv else None,
        'server_version_dec': int(mv.group(1), 16) if mv else None,
        'cipher_hex': (mc.group(1) + mc.group(2)).lower() if mc else None,
        'cipher_dec': int(mc.group(1) + mc.group(2), 16) if mc else None,
        'extension_ids': exts,
        'extension_names': ext_names,
        'grease_excluded': True,
    }
    if rec['server_version_dec'] is not None and rec['cipher_dec'] is not None:
        full = f"{rec['server_version_dec']},{rec['cipher_dec']},{'-'.join(str(x) for x in exts)}"
        rec['ja3s_full'] = full
        rec['ja3s'] = hashlib.md5(full.encode('ascii')).hexdigest()
    return rec


def parse_handshake_summary(text):
    out = {}
    m = re.search(r'^Protocol\s*:\s*(\S+)', text, re.M)
    out['protocol'] = m.group(1) if m else None
    m = re.search(r'Cipher\s+is\s+(\S+)', text)
    out['cipher_is'] = m.group(1) if m else None
    m = re.search(r'^Cipher\s*:\s*(.+)$', text, re.M)
    out['cipher_line'] = m.group(1).strip() if m else None
    m = re.search(r'Verify return code:\s*(.*)', text)
    out['verify_return_code'] = m.group(1).strip() if m else None
    m = re.search(r'Server Temp Key:\s*(.*)', text)
    out['server_temp_key'] = m.group(1).strip() if m else None
    return out


def parse_pem_chain(text):
    blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', text, re.S)
    uniq = []
    for b in blocks:
        if b not in uniq:
            uniq.append(b)
    return uniq


def cert_details(pem_block, is_leaf=False):
    cert = x509.load_pem_x509_certificate(pem_block.encode('ascii'))
    fp256 = cert.fingerprint(hashes.SHA256()).hex().upper()
    fp256_colon = ':'.join(fp256[i:i + 2] for i in range(0, len(fp256), 2))
    fp1 = cert.fingerprint(hashes.SHA1()).hex().upper()
    fp1_colon = ':'.join(fp1[i:i + 2] for i in range(0, len(fp1), 2))
    sans = []
    try:
        ext = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME)
        sans = [str(v) for v in ext.value.get_values_for_type(x509.DNSName)]
        for ip in ext.value.get_values_for_type(x509.IPAddress):
            sans.append('IP:' + str(ip))
    except Exception:
        pass
    d = {
        'subject': cert.subject.rfc4514_string(),
        'issuer': cert.issuer.rfc4514_string(),
        'serial_hex': format(cert.serial_number, 'X'),
        'not_before_utc': utc_from_dt(cert.not_valid_before_utc),
        'not_after_utc': utc_from_dt(cert.not_valid_after_utc),
        'sans': sans,
        'sha256_fingerprint': fp256_colon,
        'sha256_fingerprint_compact': fp256,
        'sha1_fingerprint': fp1_colon,
        'signature_algorithm': cert.signature_algorithm_oid._name,
        'public_key_type': type(cert.public_key()).__name__,
        'version': cert.version.name,
        'is_leaf': is_leaf,
    }
    try:
        d['public_key_bits'] = cert.public_key().key_size
    except Exception:
        pass
    try:
        bc = cert.extensions.get_extension_for_oid(ExtensionOID.BASIC_CONSTRAINTS).value
        d['basic_constraints_ca'] = bc.ca
        d['basic_constraints_path_length'] = bc.path_length
    except Exception:
        pass
    try:
        eku = cert.extensions.get_extension_for_oid(ExtensionOID.EXTENDED_KEY_USAGE).value
        d['extended_key_usage'] = [o._name for o in eku]
    except Exception:
        pass
    return d


def main():
    for d in (CERTS, HANDSHAKES):
        d.mkdir(parents=True, exist_ok=True)
    results = []
    limiter = C.RateLimiter(1.15, 0.45)
    hosts = sys.argv[1:] if len(sys.argv) > 1 else TLS_HOSTS
    for host in hosts:
        limiter.wait()
        t0 = C.utc_now()
        ips, err = resolve_ipv4(host)
        out_file = HANDSHAKES / f'{host}_showcerts_trace.txt'
        cmd = f"echo | timeout 25 openssl s_client -4 -connect {host}:443 -servername {host} -showcerts -trace"
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=40)
        t1 = C.utc_now()
        raw = p.stdout + ('\n---STDERR---\n' + p.stderr if p.stderr.strip() else '')
        out_file.write_text(raw, encoding='utf-8', errors='replace')
        pem_chain = parse_pem_chain(p.stdout)
        meta = {
            'host': host, 'timestamp_utc': t0, 'timestamp_utc_end': t1,
            'peer_ipv4_resolved': ips, 'resolve_error': err,
            'openssl_rc': p.returncode, 'openssl_stderr': p.stderr.strip()[-1000:],
            'openssl_cmd': cmd, 'handshake_trace_file': str(out_file.relative_to(C.ROOT)),
            'pem_blocks_in_sclient_output': len(pem_chain),
            'handshake_summary': parse_handshake_summary(p.stdout),
            'server_hello': parse_server_hello(p.stdout),
            'certificates': [],
        }
        if pem_chain:
            leaf_pem = pem_chain[0]
            leaf_path = CERTS / f'{host}_leaf.pem'
            chain_path = CERTS / f'{host}_chain.pem'
            leaf_path.write_text(leaf_pem + '\n', encoding='ascii')
            chain_path.write_text('\n'.join(pem_chain) + '\n', encoding='ascii')
            meta['leaf_pem_file'] = str(leaf_path.relative_to(C.ROOT))
            meta['chain_pem_file'] = str(chain_path.relative_to(C.ROOT))
            for i, pem in enumerate(pem_chain):
                try:
                    cd = cert_details(pem, is_leaf=(i == 0))
                    cd['chain_index'] = i
                    meta['certificates'].append(cd)
                except Exception as e:
                    meta['certificates'].append({'chain_index': i, 'error': str(e)})
        cert_json = CERTS / f'{host}.json'
        meta['cert_json_file'] = str(cert_json.relative_to(C.ROOT))
        C.jwrite(cert_json, meta)
        results.append(meta)
        leaf = meta['certificates'][0] if meta['certificates'] else {}
        sh = meta['server_hello']
        print(f"{host}: ip={ips} proto={meta['handshake_summary'].get('protocol')} cipher={meta['handshake_summary'].get('cipher_is')} leaf_subj={leaf.get('subject')} issuer={leaf.get('issuer')} valid={leaf.get('not_before_utc')}..{leaf.get('not_after_utc')} ja3s={sh.get('ja3s')} full={sh.get('ja3s_full')} chain={len(meta['certificates'])}")
    summary_path = OUT / 'tls-ja3s-summary.json'
    existing = {}
    if summary_path.exists():
        try:
            existing = {h['host']: h for h in json.loads(summary_path.read_text()).get('hosts', [])}
        except Exception:
            existing = {}
    for r in results:
        existing[r['host']] = r
    order = list(TLS_HOSTS) + ['www.zgg77.com'] + [h for h in existing if h not in TLS_HOSTS and h != 'www.zgg77.com']
    ordered = [existing[h] for h in order if h in existing]
    C.jwrite(summary_path, {
        'collected_utc': C.utc_now(),
        'method_note': 'Live tshark capture unavailable to uid 1000 (CAP_NET_RAW missing; /usr/bin/dumpcap not executable). JA3S computed per Salesforce JA3S spec (md5(SSLVersion,Cipher,SSLExtensions)) from ServerHello parsed out of openssl s_client -trace (OpenSSL 3.6.5 ClientHello). TShark 4.6.10 is installed and exposes tls.handshake.ja3s but could not capture.',
        'tool_versions': {'openssl': '3.6.5', 'tshark_installed': '4.6.10 (capture not permitted)'},
        'hosts': ordered,
    })
    print('TLS collection done', C.utc_now())


if __name__ == '__main__':
    main()
