#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the O.E.KI (0/49646-video.html) STIX 2.1 bundles and provenance tables (2026-12-25)."""
import os, sys, json, uuid, hashlib, csv, re, datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import oeki_model as M

import stix2
from stix2 import v21
from stix2patterns.validator import run_validator
import jsonschema

OUT_DIR = ROOT / '3' / 'stix'
OUT_DIR.mkdir(parents=True, exist_ok=True)

NS = uuid.uuid5(uuid.NAMESPACE_URL, 'https://example.org/oeki/darksword-2026-12-25')
def sid(typ, key):
    return f"{typ}--{uuid.uuid5(NS, typ + ':' + str(key))}"

NOW = M.BASE_TIME
IDENT_ID = sid('identity', 'oeki-recon-team')
EXT_ID = sid('extension-definition', 'oeki-infrastructure-evolution')
TLP_EXT_ID = 'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d'  # official OASIS TLP 2.0 extension

ALL = {}          # id -> serialized dict
ORDER = []        # IDs in creation order
KEY2ID = {}       # model key -> STIX id
PROV_ROWS = []    # field-level provenance rows

def add(obj, key=None, prov=None):
    if isinstance(obj, dict):
        d = dict(obj)
    else:
        d = json.loads(obj.serialize())
    oid = d['id']
    if oid in ALL:
        return oid
    ALL[oid] = d
    ORDER.append(oid)
    if key:
        KEY2ID[key] = oid
    return oid

def conf(code):
    return M.ADMIRALTY.get(code, (50, 'unverified_hypothesis'))[0]
def grade(code):
    return M.ADMIRALTY.get(code, (50, 'unverified_hypothesis'))[1]

def tlp_refs(level):
    return [M.TLP[level]]

def prov_block(evidence, method='Repository review + first-party active collection (2026-12-25 UTC)', sources=None, collected_at=M.BASE_TIME):
    return {
        'sources': sources or ['repository: README.md / 2/ANALYSIS.md / 2/iocs-2026-12-24.csv / 2/ct / 2/samples', 'active reconnaissance 2026-12-25: DoH DNS, WHOIS/RDAP, TLS, HTTP(S), JARM/JA3S, nmap, Chromium rendering'],
        'collection_method': method,
        'collected_at': collected_at,
        'evidence': evidence,
    }

# ---------------------------------------------------------------------------
# 1. Marking definitions (TLP 2.0 official) + TLP extension-definition
# ---------------------------------------------------------------------------
tlp_created = '2022-10-01T00:00:00.000Z'
for lvl, mid in M.TLP.items():
    add({
        'type': 'marking-definition', 'spec_version': '2.1', 'id': mid,
        'created': tlp_created, 'name': M.TLP_NAMES[lvl],
        'extensions': {TLP_EXT_ID: {'extension_type': 'property-extension', 'tlp_2_0': lvl}},
    })
add({
    'type': 'extension-definition', 'spec_version': '2.1', 'id': TLP_EXT_ID,
    'created': '2022-10-01T00:00:00.000Z', 'modified': '2022-10-01T00:00:00.000Z', 'created_by_ref': IDENT_ID,
    'name': 'TLP 2.0 Marking Definition Extension',
    'description': 'Official OASIS TLP 2.0 marking-definition extension (CLEAR/GREEN/AMBER/AMBER+STRICT/RED) used for STIX 2.1 TLP 2.0 markings.',
    'schema': 'https://raw.githubusercontent.com/oasis-open/cti-stix-common-objects/main/extension-definition-specifications/tlp-2.0/extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d.json',
    'version': '1.0.0', 'extension_types': ['property-extension'], 'extension_properties': ['tlp_2_0'],
    'external_references': [{'source_name': 'oasis-cti-stix-common-objects', 'url': 'https://github.com/oasis-open/cti-stix-common-objects/tree/main/extension-definition-specifications/tlp-2.0'}],
    'object_marking_refs': [M.TLP['clear']],
})

# identity
ident = v21.Identity(id=IDENT_ID, name='DarkSword Site Report — Recon Team (2026-12-25)',
                     description='Independent threat-intelligence analysis of the O.E.KI / 0/49646-video.html attack chain; active recon 2026-12-25 UTC; no exploitation, no login, no writes to targets.',
                     identity_class='organization', created=NOW, modified=NOW,
                     object_marking_refs=tlp_refs('clear'),
                     allow_custom=True, x_role='report-producer')
add(ident)

# evolution extension-definition
ext = v21.ExtensionDefinition(
    id=EXT_ID, name='O.E.KI Infrastructure Evolution Extension',
    description='Evolution semantics for O.E.KI infrastructure objects: churn_role, predecessor_ref, successor_ref, retired_reason, active_window, reuse_of_fingerprint.',
    schema='https://example.org/oeki/stix/infrastructure-evolution-1.0.schema.json', version='1.0.0',
    extension_types=['property-extension'],
    extension_properties=['churn_role','predecessor_ref','successor_ref','retired_reason','active_window','reuse_of_fingerprint'],
    created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    external_references=[{'source_name':'oeki-recon-2026-12-25','description':'Schema colocated at 3/stix/oeki-infrastructure-evolution.schema.json and 3/stix/reference/'}],
    object_marking_refs=tlp_refs('clear'), allow_custom=True, x_role='extension-definition')
add(ext)

# ---------------------------------------------------------------------------
# 2. ATT&CK patterns
# ---------------------------------------------------------------------------
ATTACK2ID = {}
ATTACK_BY_MITRE = {}
for (tid, name, tactic, desc, status, confidence, admiralty, evidence) in M.ATTACK_PATTERNS:
    stix_id = sid('attack-pattern', tid)
    obj = v21.AttackPattern(
        id=stix_id, name=name, description=desc,
        external_references=[{'source_name':'mitre-attack','external_id':tid,'url':f'https://attack.mitre.org/techniques/{tid.replace(".", "/")}/'}],
        kill_chain_phases=[{'kill_chain_name':'mitre-attack','phase_name':tactic}],
        created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('green' if status == 'used' else 'amber'),
        allow_custom=True,
        x_mitre_id=tid, x_technique_status=status, x_confidence=confidence, x_admiralty=admiralty,
        x_evidence_grade=grade(admiralty), x_evidence_refs=evidence,
        x_provenance=prov_block(evidence, 'MITRE ATT&CK mapping from observed behaviour; see evidence paths'),
    )
    add(obj)
    ATTACK2ID[tid] = stix_id
    ATTACK_BY_MITRE[tid] = stix_id

# ---------------------------------------------------------------------------
# 3. Infrastructure clusters and nodes
# ---------------------------------------------------------------------------
KILLCHAIN = {
    'cluster-all': [('lockheed-martin-cyber-kill-chain','reconnaissance'),('lockheed-martin-cyber-kill-chain','weaponization'),('lockheed-martin-cyber-kill-chain','delivery'),('lockheed-martin-cyber-kill-chain','exploitation'),('lockheed-martin-cyber-kill-chain','installation'),('lockheed-martin-cyber-kill-chain','command-and-control'),('lockheed-martin-cyber-kill-chain','actions-on-objectives'),('mitre-attack','resource-development'),('mitre-attack','initial-access'),('mitre-attack','command-and-control')],
    'cluster-lure': [('lockheed-martin-cyber-kill-chain','delivery'),('mitre-attack','initial-access'),('mitre-attack','resource-development')],
    'cluster-delivery': [('lockheed-martin-cyber-kill-chain','weaponization'),('lockheed-martin-cyber-kill-chain','delivery'),('lockheed-martin-cyber-kill-chain','exploitation'),('mitre-attack','resource-development'),('mitre-attack','initial-access')],
    'cluster-c2': [('lockheed-martin-cyber-kill-chain','command-and-control'),('lockheed-martin-cyber-kill-chain','actions-on-objectives'),('mitre-attack','command-and-control'),('mitre-attack','exfiltration')],
    'cluster-shell': [('lockheed-martin-cyber-kill-chain','weaponization'),('lockheed-martin-cyber-kill-chain','installation'),('mitre-attack','resource-development')],
}
def node_kc(key, types, role):
    if key in KILLCHAIN: return KILLCHAIN[key]
    t = set(types)
    if 'command-and-control' in t:
        return [('lockheed-martin-cyber-kill-chain','command-and-control'),('mitre-attack','command-and-control')]
    if 'phishing' in t:
        return [('lockheed-martin-cyber-kill-chain','delivery'),('mitre-attack','initial-access')]
    if 'staging' in t:
        return [('lockheed-martin-cyber-kill-chain','weaponization'),('lockheed-martin-cyber-kill-chain','delivery'),('mitre-attack','resource-development')]
    if 'hosting-malware' in t:
        return [('lockheed-martin-cyber-kill-chain','installation'),('mitre-attack','resource-development')]
    return [('mitre-attack','resource-development')]

ATTACK_MAP = {
    'cluster-all': ['T1583','T1583.001','T1583.003','T1583.004','T1583.006','T1584.001','T1608','T1608.001','T1608.003','T1608.004','T1608.005','T1189','T1204.001','T1071.001','T1573.002','T1041'],
    'cluster-lure': ['T1608.004','T1608.005','T1566.002','T1566.003','T1189','T1204.001','T1584.001'],
    'cluster-delivery': ['T1583.001','T1583.006','T1608.001','T1608.003','T1608.004','T1608.005','T1189','T1204.001','T1105','T1071.001','T1573.002'],
    'cluster-c2': ['T1583.001','T1583.003','T1608.003','T1071.001','T1573.002','T1041','T1056.001','T1005'],
    'cluster-shell': ['T1583.001','T1583.003','T1583.004','T1583.006','T1608.003'],
    'gepvh': ['T1608.004','T1608.005','T1566.002','T1566.003','T1189','T1204.001'],
    '99vv89': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    '99vv82': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    'qyul30': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    '99jj16': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    'qyl0016': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    '99re': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    'zgg77': ['T1584.001','T1608.004','T1608.005','T1189','T1204.001'],
    'del-tf': ['T1583.001','T1583.006','T1608.001','T1608.003','T1608.004','T1608.005','T1189','T1204.001','T1105','T1071.001','T1573.002','T1027'],
    'del-ttfs': ['T1583.001','T1583.006','T1608.001','T1608.003','T1608.004','T1608.005','T1189','T1204.001','T1105','T1071.001','T1573.002','T1027'],
    'shell-dzhkfz': ['T1583.001','T1583.006','T1608.003'],
    'shell-wtyubz': ['T1583.001','T1583.006','T1608.003'],
    'c2-domains': ['T1583.001','T1583.003','T1608.003','T1071.001','T1573.002','T1041','T1056.001','T1005'],
    'c2-ip': ['T1583.003','T1071.001','T1573.002'],
    'c2-kjd': ['T1583.001','T1583.003','T1608.003'],
    'c2-admin': ['T1583.001','T1583.003','T1608.003','T1071.001'],
    'c2-54': ['T1583.003','T1071.001'],
    'shell-hsykfz': ['T1583.001','T1583.003','T1583.004','T1583.006','T1608.003'],
    'shell-shebvb': ['T1583.001','T1583.003','T1583.004','T1583.006','T1608.003'],
    'shell-zxcmnbd': ['T1583.001','T1608.003'],
    'shell-wewrt': ['T1583.001','T1608.003'],
    'shell-ajhsftee': ['T1583.001','T1583.003','T1608.003'],
    'shell-sddfgth': ['T1583.001','T1608.003'],
    'be-hsykfz-main': ['T1583.003','T1583.004','T1583.006'],
    'be-hsykfz-sha': ['T1583.003','T1583.004','T1583.006'],
    'be-shebvb-main': ['T1583.003','T1583.004','T1583.006'],
    'be-shebvb-sha': ['T1583.003','T1583.004','T1583.006'],
    'be-sgx': ['T1583.003','T1583.006'],
    'be-ajhsftee-95': ['T1583.003','T1583.004','T1583.006'],
    'be-sqcdn': ['T1583.006'],
}

def make_infra(d, is_cluster=False):
    key = d['key']
    stix_id = sid('infrastructure', key)
    code = d.get('admiralty', 'B2')
    ev = d.get('evidence', [])
    c = conf(code)
    pred = d.get('predecessor'); succ = d.get('successor')
    ext_vals = {
        'extension_type': 'property-extension',
        'churn_role': d.get('churn_role','reused'),
        'predecessor_ref': sid('infrastructure', pred) if pred else None,
        'successor_ref': sid('infrastructure', succ) if succ else None,
        'retired_reason': d.get('retired_reason'),
        'active_window': {
            'first_seen': d.get('first_seen'), 'last_seen': d.get('last_seen'),
            'observation_window': {'baseline': '2026-10-29/30', 'refresh': '2026-12-24T05:00-05:45Z', 'active_recon': '2026-12-25T15:36-16:15Z'},
            'status': d.get('status','active'),
        },
        'reuse_of_fingerprint': d.get('reuse_of_fingerprint', []),
    }
    obj = v21.Infrastructure(
        id=stix_id, name=d['name'], description=d.get('description',''),
        infrastructure_types=d.get('infra_types', ['unknown']),
        aliases=d.get('aliases') or [],
        kill_chain_phases=[{'kill_chain_name': a, 'phase_name': b} for a,b in node_kc(key, d.get('infra_types',[]), d.get('role',''))],
        first_seen=d.get('first_seen'), last_seen=d.get('last_seen'),
        confidence=c, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs(d.get('tlp','amber')),
        extensions={EXT_ID: ext_vals},
        allow_custom=True,
        x_role=d.get('role',''), x_ownership=d.get('ownership',''),
        x_attribution_status='attributed_used_by_campaign' if d.get('status') != 'retired' else 'attributed_historical',
        x_status=d.get('status','active'), x_evidence_grade=grade(code), x_admiralty=code,
        x_attack_techniques=[{'mitre_id': t, 'attack_pattern_ref': ATTACK2ID.get(t)} for t in ATTACK_MAP.get(key, [])],
        x_evidence_refs=ev,
        x_provenance=prov_block(ev),
        x_tlp_category='amber',
    )
    add(obj, key=key)
    # provenance rows
    for fld, val, src in [
        ('name', d['name'], 'repository + active recon'),
        ('infrastructure_types', ','.join(d.get('infra_types',[])), 'role assessment from repo + active recon'),
        ('first_seen', d.get('first_seen'), 'WHOIS/cert/repo observation (see evidence)'),
        ('last_seen', d.get('last_seen'), 'active recon 2026-12-25 or last historical evidence'),
        ('confidence', str(c), f'Admiralty {code} -> {c}/100 (formula in report 3.3)'),
        ('churn_role', d.get('churn_role',''), 'migration analysis'),
        ('description', d.get('description','')[:160], 'synthesis of evidence'),
    ]:
        PROV_ROWS.append(dict(object_id=stix_id, object_type='infrastructure', field=fld, value=val, source=src, method='repository review + active recon', collected_at=M.BASE_TIME, evidence='; '.join(ev[:4]), evidence_grade=grade(code), admiralty=code, confidence=c))
    return stix_id

CLUSTER_BY_KEY = {c['key']: c for c in M.CLUSTERS}
for c in M.CLUSTERS:
    make_infra(c, is_cluster=True)
for n in M.NODES:
    make_infra(n, is_cluster=False)

# ---------------------------------------------------------------------------
# 4. SCOs: domains, IPs, IPv6, ASNs, URLs, certs, files, email/user
# ---------------------------------------------------------------------------
def add_sco(key, obj, prov=None):
    oid = add(obj, key=key)
    return oid

# Domain SCOs
for key,(val, node_key, role, fs, ls, cat) in M.DOMAINS.items():
    oid = add_sco('domain:'+key, v21.DomainName(
        id=sid('domain-name', val), value=val, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_role=role, x_node=node_key, x_first_seen=fs, x_last_seen=ls,
        x_blocklist_category=cat, x_status='active' if ls >= '2026-12-25' else 'retired/parked',
        x_evidence_refs=['3/evidence/derived/dns-observations-2026-12-25.json','2/dns-2026-12-24.txt'],
        x_provenance=prov_block(['3/evidence/derived/dns-observations-2026-12-25.json','2/dns-2026-12-24.txt','2/whois-2026-12-24.txt']),
    ))
    KEY2ID['domain:'+key] = oid

# IPv4 SCOs
ASNS = {}  # number -> dict
for key,(val, node_key, role, fs, ls, cat, asn, asn_name, hosting) in list(M.IPS.items()) + list(M.EXTRA_IPS.items()):
    oid = add_sco('ip:'+key, v21.IPv4Address(
        id=sid('ipv4-addr', val), value=val, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_role=role, x_node=node_key, x_first_seen=fs, x_last_seen=ls,
        x_blocklist_category=cat, x_asn=asn, x_asn_name=asn_name, x_hosting=hosting,
        x_shared_cdn=any(x in hosting.lower() for x in ['shared','cdn','edge','anycast','parking']),
        x_evidence_refs=['3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json','3/evidence/ports/'],
        x_provenance=prov_block(['3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json','3/evidence/ports/','3/evidence/derived/dns-observations-2026-12-25.json']),
    ))
    KEY2ID['ip:'+key] = oid
    if asn not in ASNS:
        ASNS[asn] = dict(number=asn, name=asn_name, hosting=hosting, first_seen=fs, last_seen=ls, cat='watchlist' if 'shared' in hosting.lower() or 'edge' in hosting.lower() or 'parking' in hosting.lower() else 'blocklist')

# IPv6 SCOs
for val, node_key, role, cat in M.IPV6S:
    oid = add_sco('ipv6:'+val, v21.IPv6Address(
        id=sid('ipv6-addr', val), value=val, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_role=role, x_node=node_key, x_blocklist_category=cat, x_shared_cdn=True,
        x_first_seen='2026-10-29T00:00:00Z', x_last_seen=M.RECON_END,
        x_evidence_refs=['3/evidence/derived/dns-observations-2026-12-25.json'],
        x_provenance=prov_block(['3/evidence/derived/dns-observations-2026-12-25.json']),
    ))
    KEY2ID['ipv6:'+val] = oid

# ASN SCOs
ASN_RIR = {16509:'arin',136907:'apnic',24429:'apnic',13335:'arin',46844:'arin',45102:'apnic',216382:'arin',154376:'apnic',153706:'apnic'}
for num, info in sorted(ASNS.items()):
    oid = add_sco('asn:'+str(num), v21.AutonomousSystem(
        id=sid('autonomous-system', str(num)), number=num, name=info['name'].split(' - ')[0],
        rir=ASN_RIR.get(num), created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_asn='AS%d' % num, x_asn_name=info['name'], x_role=info['hosting'],
        x_blocklist_category=info['cat'], x_first_seen=info['first_seen'], x_last_seen=info['last_seen'],
        x_evidence_refs=['3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'],
        x_provenance=prov_block(['3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'], 'Team Cymru whois / RIPE Stat / ipinfo / Shodan InternetDB'),
    ))
    KEY2ID['asn:'+str(num)] = oid

# URL SCOs (model + additional chain URLs)
EXTRA_URLS = {
    'url-tf-frame-base': ('https://tf.dzhkfz.cn/next-chain/frame.html','del-tf','frame gate URL (without channel)','2026-10-29T01:58:40Z',M.RECON_END,'blocklist'),
    'url-tf-rce-module': ('https://tf.dzhkfz.cn/next-chain/rce_module.js','del-tf','iOS18 rce_module.js','2026-10-29T01:58:40Z',M.RECON_END,'blocklist'),
    'url-tf-rce-worker-184': ('https://tf.dzhkfz.cn/next-chain/rce_worker_18.4.js','del-tf','iOS18 rce_worker_18.4.js','2026-10-29T01:58:40Z',M.RECON_END,'blocklist'),
    'url-tf-rce-worker-186': ('https://tf.dzhkfz.cn/next-chain/rce_worker_18.6.js','del-tf','iOS18 rce_worker_18.6.js','2026-10-29T01:58:40Z',M.RECON_END,'blocklist'),
    'url-tf-rce-worker-187': ('https://tf.dzhkfz.cn/next-chain/rce_worker_18.7.js','del-tf','iOS18 rce_worker_18.7.js','2026-10-29T01:58:40Z',M.RECON_END,'blocklist'),
    'url-tf-sbx0': ('https://tf.dzhkfz.cn/next-chain/sbx0_main_18.4.js','del-tf','iOS18 hidden stage sbx0_main_18.4.js','2026-12-25T15:42:00Z',M.RECON_END,'blocklist'),
    'url-tf-sbx1': ('https://tf.dzhkfz.cn/next-chain/sbx1_main.js','del-tf','iOS18 hidden stage sbx1_main.js','2026-12-25T15:42:00Z',M.RECON_END,'blocklist'),
    'url-ttfs-sbx0': ('https://ttfs.wtyubz.top/next-chain/sbx0_main_18.4.js','del-ttfs','iOS18 hidden stage sbx0_main_18.4.js','2026-12-25T15:42:00Z',M.RECON_END,'blocklist'),
    'url-ttfs-sbx1': ('https://ttfs.wtyubz.top/next-chain/sbx1_main.js','del-ttfs','iOS18 hidden stage sbx1_main.js','2026-12-25T15:42:00Z',M.RECON_END,'blocklist'),
    'url-ttfs-frame': ('https://ttfs.wtyubz.top/next-chain/frame.html?c=O.E.KI','del-ttfs','iOS18 frame gate URL','2026-12-24T05:45:00Z',M.RECON_END,'blocklist'),
    'url-ttfs-peworker': ('https://ttfs.wtyubz.top/next-chain/pe_worker.js','del-ttfs','C2 agent pe_worker.js','2026-12-24T05:45:00Z',M.RECON_END,'blocklist'),
    'url-c2-root37': ('https://37ole7no82xtgse.icu/','c2-domains','C2 root (302 decoy to baidu.com)','2026-10-29T00:00:00Z',M.RECON_END,'watchlist'),
    'url-c2-rootryh': ('https://ryh0o60i5lem3xs.icu/','c2-domains','C2 root (302 decoy to baidu.com)','2026-10-29T00:00:00Z',M.RECON_END,'watchlist'),
    'url-ttfs-http-weifile': ('http://ttfs.wtyubz.top/channel/O.E.KI/weifile/weifile.html','del-ttfs','plain-HTTP delivery (no redirect observed; block HTTPS-only bypass)','2026-12-25T15:52:00Z',M.RECON_END,'blocklist'),
    'url-tf-http-weifile': ('http://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html','del-tf','plain-HTTP delivery (no redirect observed)','2026-12-25T15:52:00Z',M.RECON_END,'blocklist'),
}
for key,(val, node_key, role, fs, ls, cat) in list(M.URLS.items()) + list(EXTRA_URLS.items()):
    oid = add_sco('url:'+key, v21.URL(
        id=sid('url', val), value=val, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_role=role, x_node=node_key, x_first_seen=fs, x_last_seen=ls,
        x_blocklist_category=cat, x_evidence_refs=['3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md','3/evidence/opsec/c2/'],
        x_provenance=prov_block(['3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md','3/evidence/opsec/c2/']),
    ))
    KEY2ID['url:'+key] = oid

print('after scos domains/ips/asns/urls:', len(ALL))

# save state for part 2 (certs, files, malware, campaign, indicators, relationships, report)
with open(ROOT/'3'/'scripts'/'_build_state.json','w') as f:
    json.dump({'n_objects': len(ALL)}, f)

# ---------------------------------------------------------------------------
# 5. Certificates (selected from 3/evidence/derived/cert-catalog-2026-12-25.json)
# ---------------------------------------------------------------------------
CAT = json.load(open(ROOT/'3'/'evidence'/'derived'/'cert-catalog-2026-12-25.json'))['certs']
BY_PREFIX = {}
for d in CAT:
    BY_PREFIX[d['sha256'][:8]] = d

CERT_WANT = [
    # C2 old/new, admin, kjd
    ('49b6e878','c2-domains','C2 shared leaf certificate (current, 2026-12-22; SAN 37ole+ryh0)','blocklist'),
    ('25bd6935','c2-domains','C2 shared leaf certificate (previous, 2026-10-23; SAN 37ole+ryh0)','watchlist'),
    ('64ec6ad0','c2-admin','asfdgf.kjd-ptd.com admin console leaf certificate (2026-10-31)','blocklist'),
    ('626c8ae9','c2-kjd','back-sh-d.kjd-ptd.com certificate (2026-10-19)','watchlist'),
    ('df620d83','c2-kjd','file-sh-d.kjd-ptd.com certificate (2026-10-19)','watchlist'),
    ('f479dfde','c2-kjd','merww-sh-d.kjd-ptd.com certificate (2026-10-19)','watchlist'),
    # delivery wildcards
    ('d084ed73','shell-dzhkfz','*.dzhkfz.cn wildcard (2026-11-14)','watchlist'),
    ('1bf1650e','shell-dzhkfz','*.dzhkfz.cn wildcard (2026-12-13; current tf.dzhkfz.cn)','watchlist'),
    ('6ff4af46','shell-wtyubz','*.wtyubz.top wildcard (2026-12-17; current ttfs.wtyubz.top)','watchlist'),
    # shell wildcards/beian
    ('fcb85b44','shell-hsykfz','*.hsykfz.cn wildcard (2026-11-14)','watchlist'),
    ('caafca42','shell-hsykfz','*.hsykfz.cn wildcard (2026-12-13)','watchlist'),
    ('84030209','shell-shebvb','*.shebvb.cn wildcard (2026-11-14)','watchlist'),
    ('dd88d50d','shell-shebvb','*.shebvb.cn wildcard (2026-12-13)','watchlist'),
    ('6307d717','shell-zxcmnbd','*.zxcmnbd.top wildcard (2026-11-14)','watchlist'),
    ('3000b152','shell-zxcmnbd','*.zxcmnbd.top wildcard (2026-12-13)','watchlist'),
    ('94d578b6','shell-wewrt','*.wewrt.top wildcard (2026-11-14)','watchlist'),
    ('2b7f01bc','shell-wewrt','*.wewrt.top wildcard (2026-12-13)','watchlist'),
    ('c3241ae3','shell-ajhsftee','*.ajhsftee.top wildcard (2026-11-15)','watchlist'),
    ('0071d60a','shell-sddfgth','*.sddfgth.top wildcard (2026-11-15; lapsed/parked)','watchlist'),
    ('e5d304e1','shell-dzhkfz','beian.dzhkfz.cn cert (2026-12-05)','watchlist'),
    ('4885cac8','shell-hsykfz','beian.hsykfz.cn cert (2026-12-05)','watchlist'),
    ('11e41dd4','shell-shebvb','beian.shebvb.cn cert (2026-12-06)','watchlist'),
    ('e73529c8','shell-wewrt','beian.wewrt.top cert (2026-12-05)','watchlist'),
    ('92c56f84','shell-zxcmnbd','beian.zxcmnbd.top cert (2026-12-06)','watchlist'),
    ('456f120f','shell-sddfgth','beian.sddfgth.top cert (2026-12-05)','watchlist'),
    ('9055ee76','be-ajhsftee-95','beian.ajhsftee.top cert (2026-12-06; 95.40.1.80)','blocklist'),
    ('5e8b8eeb','shell-wtyubz','beian.wtyubz.top cert (2026-12-17)','watchlist'),
    ('08ce10a1','be-sqcdn','sqcdn.wewrt.top cert (2026-12-17)','watchlist'),
    # backend latest certs
    ('a0726bfb','be-hsykfz-main','admin-main.hsykfz.cn cert (2026-11-27)','blocklist'),
    ('e89eee79','be-hsykfz-main','back-main.hsykfz.cn cert (2026-11-27)','blocklist'),
    ('0855bd97','be-hsykfz-sha','admin-sh-a.hsykfz.cn cert (2026-11-27)','blocklist'),
    ('56e9695d','be-hsykfz-sha','back-sh-a.hsykfz.cn cert (2026-11-27)','blocklist'),
    ('62d62d50','be-hsykfz-sha','file-sh-a.hsykfz.cn cert (2026-11-27)','blocklist'),
    ('496fc037','be-sgx','sgx.hsykfz.cn cert (2026-11-20)','watchlist'),
    ('4c65e353','be-shebvb-main','admin-main.shebvb.cn cert (2026-12-17)','blocklist'),
    ('594ec070','be-shebvb-main','back-main.shebvb.cn cert (2026-12-17)','blocklist'),
    ('12ac834d','be-shebvb-sha','admin-sh-a.shebvb.cn cert (2026-12-17)','blocklist'),
    ('3cbe5c1b','be-shebvb-sha','back-sh-a.shebvb.cn cert (2026-12-17)','blocklist'),
    ('0f23f0f8','be-shebvb-sha','file-sh-a.shebvb.cn cert (2026-12-17)','blocklist'),
    # landing certs (active TLS)
    ('72f0006c','gepvh','gepvh.com current leaf (2026-11-05; GTS WE1; CT cert_sha 85e8c53a)','watchlist'),
    ('45be3359','99vv89','99vv89.com current leaf (2026-11-28; LE YE1)','watchlist'),
    ('b51dd888','99vv82','99vv82.com current leaf (2026-12-12; GTS WE1)','watchlist'),
    ('82868b09','qyul30','qyul30.com current leaf (2026-11-11; LE YE2)','watchlist'),
    ('54bcd82d','99jj16','99jj16.com current leaf (2026-11-05; GTS WE1)','watchlist'),
    ('bcf9a544','qyl0016','qyl0016.com current leaf (2026-11-19; GTS WE1)','watchlist'),
    ('deeefa9f','99re','99re.me current leaf (2026-11-07; LE YE2)','watchlist'),
    ('24d09993','zgg77','zgg77.com current leaf (2026-10-28; GTS WE1)','watchlist'),
]
CERTS_BY_NODE = {}
for pref, node_key, role, cat in CERT_WANT:
    d = BY_PREFIX.get(pref)
    if not d:
        print('MISSING CERT', pref, role); continue
    sha = d['sha256']
    cert_id = add_sco('cert:'+sha, v21.X509Certificate(
        id=sid('x509-certificate', sha), hashes={'SHA-256': sha},
        serial_number=d.get('serial_hex') or None,
        issuer=d.get('issuer'), subject=d.get('subject') or d.get('common_name'),
        validity_not_before=d.get('not_before'), validity_not_after=d.get('not_after'),
        created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_role=role, x_node=node_key, x_common_name=d.get('common_name'),
        x_san=d.get('sans', []), x_source=d.get('source'), x_pem_path=d.get('pem_path'),
        x_blocklist_category=cat, x_first_seen=d.get('not_before'), x_last_seen=M.RECON_END,
        x_evidence_refs=[p for p in [d.get('pem_path'), '3/evidence/derived/cert-catalog-2026-12-25.json', '2/new_certs-2026-12-24.csv'] if p],
        x_provenance=prov_block([p for p in [d.get('pem_path'), '2/ct/', '2/tls-2026-12-24.txt', '3/evidence/tls/'] if p], 'TLS handshake + CT + X.509 parsing'),
    ))
    KEY2ID['cert:'+pref] = cert_id
    CERTS_BY_NODE.setdefault(node_key, []).append(cert_id)
    PROV_ROWS.append(dict(object_id=cert_id, object_type='x509-certificate', field='SHA-256', value=sha, source='active TLS / CT', method='openssl s_client + CT / X.509 parse', collected_at=M.BASE_TIME, evidence=d.get('pem_path') or '2/ct', evidence_grade='direct_observation', admiralty='A1', confidence=100))
    PROV_ROWS.append(dict(object_id=cert_id, object_type='x509-certificate', field='serial_number', value=d.get('serial_hex') or '', source='X.509 parse', method='cryptography x509', collected_at=M.BASE_TIME, evidence=d.get('pem_path') or '2/ct', evidence_grade='direct_observation', admiralty='A1', confidence=100))
    PROV_ROWS.append(dict(object_id=cert_id, object_type='x509-certificate', field='validity', value=f"{d.get('not_before')} -> {d.get('not_after')}", source='X.509 parse', method='cryptography x509', collected_at=M.BASE_TIME, evidence=d.get('pem_path') or '2/ct', evidence_grade='direct_observation', admiralty='A1', confidence=100))

# ---------------------------------------------------------------------------
# 6. File SCOs (payloads, modules, landing HTML)
# ---------------------------------------------------------------------------
MODULES = [
    ('17480ecc0120292fb6b8b19f2fa134385dcfd0fd.js', 36636, '7b8436669563e7d317c219b26432bdaab70e39061ea2c1c70fcc201f2c19c470'),
    ('3bc0f6865c0476c0a98a76cb9924d6b3972df591.js', 36143, '675a40df5f517f8f0cd99f74c5468f56d1d8f05003e997477a2af3bc7b0105a9'),
    ('3fd66b32c44150acff3dcb80f86c759574148ed5.js', 14587, '329ae1401819da4f87e3726b7e2707afcaf62d1219c4256c828df36af0a8784a'),
    ('46ecd515ac9e99ef0603063db39303a0fd849632.js', 18073, 'b0b29b6148c4b0dbd77d33f821ca01e2d7a711988b854285a2606dcc53894abe'),
    ('4a75f0551eba446b4fa35127024a84b71d9688d6.js', 19630, '473f182b8cbbdb5b4b29b7ad875014d66f1691ed2e770c633b559d97243895a7'),
    ('5ff38f5342bb3c931bc504d6fa3523d0c8865b93.js', 14558, '080da430f7e3a38d7cad59887df30d9ac40e70d203c7aa5f5afaf0cafcb73e5f'),
    ('6beef463953ff422511395b79735ec990bed65f4.js', 24215, 'eaab0874332777ad8a03a292bcd608a3358547f9f16ab551d34eef35d5cd539e'),
    ('8835419f53fa3b270c8928d53f012d4c28b29ea4.js', 136710, '2cfa14b2cd1f3fd51406cf1ac49c761a5c26ce3994e97de7f1ca469d85248a52'),
    ('8c4451cf1258f9a8d6a8af27864f111fd69a0e99.js', 24310, '2c4a5a49a84f55db0dd5554f7a9e055dbb0eae3782986726c6dcfab84ecd6dc5'),
    ('9af53c1bb40f0328841df6149f1ef94f5336ae11.js', 164440, 'ebcc76dcd5ef596e732321a8d16eb2dee525c5d9a68c700b7885648c13c65a57'),
    ('bef10a7c014b826e9dd645984e80baf313c1635f.js', 28405, 'feb9442c39619d7bb3ff29de8e1d4bebceb1b24f8c0a63da2f2b30a1023dc94f'),
    ('f6377d5d458183d41c5fd99661c5a306b42c6255.js', 37149, 'de1a07d8978725eaa6da5658e373e88264ac90515750201bfbe17947d5a9e788'),
    ('ff4f3cb4711fb364b52de5ab04a8f83140466f89.js', 41967, '593548d714f6d48acb886d42bf576d8fd6b1ddae6f888dda0719671a53463663'),
]
FILE_DEFS = [
    ('file-weifile-cur','weifile.html','cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182',2619,'text/html','current O.E.KI weifile (iOS routing + /hit telemetry)','mal-darksword-chain',['del-tf','del-ttfs'],'2026-11-05T08:39:20Z'),
    ('file-weifile-base','weifile.html','438a3ac4a2569c1bbc112a8facc2ae176b5f82899cee637ca39635bd1180c862',2571,'text/html','baseline O.E.KI weifile (/log.html telemetry)','mal-darksword-chain',[],'2026-10-29T00:00:00Z'),
    ('file-frame','frame.html','62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5',3186,'text/html','Gofun-style frame gate (shared with J.I.N2; kit-level)','mal-darksword-chain',['del-tf','del-ttfs'],'2026-09-25T08:47:05Z'),
    ('file-rce-loader','rce_loader.js','ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49',15698,'application/javascript','iOS18 DarkSword loader; LIVE band 18.4.0-18.7.2; 18.7.3+ patched/out','mal-darksword-chain',['del-tf','del-ttfs'],'2026-10-14T17:02:47Z'),
    ('file-rce-module','rce_module.js','835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2',467374,'application/javascript','iOS18 rce_module.js','mal-darksword-chain',['del-tf','del-ttfs'],'2026-10-14T17:02:47Z'),
    ('file-worker-184','rce_worker_18.4.js','c531d1856b9d4ad5f33fdb764e43c73358401bce320eac6be073568e7f30f936',49120,'application/javascript','iOS18 rce_worker_18.4.js','mal-darksword-chain',['del-tf','del-ttfs'],'2026-10-10T21:37:32Z'),
    ('file-worker-186','rce_worker_18.6.js','8399c833d3c745a1e0d3e67d5078fa6487bf7bf354ecdbca6fe8ff1d5393d5e8',612104,'application/javascript','iOS18 rce_worker_18.6.js','mal-darksword-chain',['del-tf','del-ttfs'],'2026-10-10T21:22:36Z'),
    ('file-worker-187','rce_worker_18.7.js','72a591326ddc5ed0d7726ad4daadf7a5928818a77287ff32f540fa39d25a884a',1301753,'application/javascript','iOS18 rce_worker_18.7.js','mal-darksword-chain',['del-tf','del-ttfs'],'2026-10-10T21:22:36Z'),
    ('file-mod-186','rce_module_18.6.js','37efaa4237a28a4be411d40de80b2935be5b8c4e6731ee1f858c609142a87445',85,'application/javascript','rce_module_18.6 stub','mal-darksword-chain',['del-tf','del-ttfs'],'2026-09-25T08:47:05Z'),
    ('file-mod-187','rce_module_18.7.js','9e1f17786807560ff467367bd8f9cb0766351c80e2b40af6edfb888132285ef7',222,'application/javascript','rce_module_18.7 stub','mal-darksword-chain',['del-tf','del-ttfs'],'2026-09-25T08:47:03Z'),
    ('file-peworker-cur','pe_worker.js','ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a',878811,'application/javascript','current C2 agent pe_worker.js (C2_AGENT_VERSION 1.0.56; LM 2026-12-23)','mal-pe-worker',['del-tf','del-ttfs'],'2026-12-23T10:47:07Z'),
    ('file-peworker-base','pe_worker.js','9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed',878644,'application/javascript','baseline C2 agent pe_worker.js (Oct build)','mal-pe-worker',[],'2026-10-23T06:35:23Z'),
    ('file-sbx0','sbx0_main_18.4.js','a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59',425856,'application/javascript','hidden iOS18 stage sbx0_main_18.4.js (fetches sbx1_main.js)','mal-darksword-chain',['del-tf','del-ttfs'],'2026-09-25T08:47:04Z'),
    ('file-sbx1','sbx1_main.js','1be07adc4aca0741282a7d1cc442f28d6e7a693d09e42f3214bed81eaa1b2767',318348,'application/javascript','hidden iOS18 stage sbx1_main.js (fetches/injects pe_worker.js; unused {{LPE_64BITE}} placeholder)','mal-darksword-chain',['del-tf','del-ttfs'],'2026-10-02T18:03:10Z'),
    ('file-index-lt18','index.js','65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346',47726,'application/javascript','iOS<18 Coruna-style loader; SHA-256-derived module names; token cecd08aa6ff548c2','mal-coruna-style',['del-tf','del-ttfs'],'2026-09-25T08:47:55Z'),
    ('file-minjs','7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js','c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056',1320,'application/javascript','high-entropy iOS<18 binary asset (entropy 7.862; role unresolved)','mal-coruna-style',['del-tf','del-ttfs'],'2026-12-17T08:34:14Z'),
    ('file-gepvh-html-repo','49646-video.html','4f3b29a8b963975a66f1c8534443f52e4d752da14e94cafbdf56c322f956064c',4808,'text/html','repo baseline 0/49646-video.html lure page','',['gepvh'],'2026-10-30T11:24:56Z'),
    ('file-gepvh-html-bare','49646-video.html','0c3955de7a7baa28e14d00278f6c90faeba3dc2aa726c658f180c4975ff22e40',5084,'text/html','live bare-curl/bare-header variant (contains hidden iframe)','',['gepvh'],'2026-12-25T15:51:28Z'),
    ('file-gepvh-html-browser','49646-video.html','a57499a32cacd5054eaa0922da2ff78ff228da4429e9b7dc319b0b44dad55087',5451,'text/html','live browser-header variant (Cloudflare Insights beacon added; hidden iframe present)','',['gepvh'],'2026-12-25T15:50:16Z'),
]
for name, size, sha in MODULES:
    FILE_DEFS.append(('file-lt18-'+name[:12], name, sha, size, 'application/javascript', 'iOS<18 SHA-256-derived hashed module (13 total)', 'mal-coruna-style', ['del-tf','del-ttfs'], '2026-09-25T08:47:55Z'))

for key, name, sha, size, mime, role, mal_key, hosts, lm in FILE_DEFS:
    fid = add_sco('file:'+key, v21.File(
        id=sid('file', key), name=name, hashes={'SHA-256': sha}, size=size, mime_type=mime,
        created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'), allow_custom=True,
        x_role=role, x_malware=mal_key or None, x_hosts=hosts, x_last_modified=lm,
        x_blocklist_category='watchlist' if 'baseline' in key or 'landing' in key or key.startswith('file-gepvh') else 'blocklist',
        x_first_seen=lm, x_last_seen=M.RECON_END,
        x_evidence_refs=['3/evidence/payloads/SHA256SUMS-2026-12-25.txt','3/evidence/payloads/payload-manifest-2026-12-25.csv','0/','2/samples/'],
        x_provenance=prov_block(['3/evidence/payloads/','2/samples/','0/'], 'HTTP GET (static) + SHA-256; no execution'),
    ))
    KEY2ID['file:'+key] = fid
    PROV_ROWS.append(dict(object_id=fid, object_type='file', field='SHA-256', value=sha, source='HTTP GET / repo sample', method='SHA-256 over raw bytes', collected_at=M.BASE_TIME, evidence='3/evidence/payloads/' if 'baseline' not in key else '0/ or 2/samples', evidence_grade='direct_observation', admiralty='A1', confidence=100))

# ---------------------------------------------------------------------------
# 7. Email / user-account pivot
# ---------------------------------------------------------------------------
EMAIL_ID = add_sco('email:477454251@qq.com', v21.EmailAddress(
    id=sid('email-addr','477454251@qq.com'), value='477454251@qq.com', created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    object_marking_refs=tlp_refs('amber'), allow_custom=True,
    x_role='shared WHOIS registrant contact for dzhkfz.cn, hsykfz.cn, shebvb.cn; appears on zqykfz.cn (unrelated/app/CDN)',
    x_blocklist_category='watchlist', x_confidence=55, x_admiralty='B3', x_first_seen='2026-10-30T00:00:00Z', x_last_seen=M.RECON_END,
    x_evidence_refs=['2/whois-2026-12-24.txt','3/evidence/whois/'],
    x_provenance=prov_block(['2/whois-2026-12-24.txt','3/evidence/whois/'], 'PORT-43 WHOIS'),
))
KEY2ID['email:477454251@qq.com'] = EMAIL_ID
USER_ID = add_sco('user:477454251@qq.com', v21.UserAccount(
    id=sid('user-account','477454251@qq.com'), user_id='477454251@qq.com', display_name='Shared WHOIS registrant/agency contact (477454251@qq.com)',
    account_type='registration-contact', is_service_account=True, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    object_marking_refs=tlp_refs('amber'), allow_custom=True,
    x_role='registration-contact identity (NOT verified as a human operator or unique person)',
    x_blocklist_category='watchlist', x_confidence=45, x_admiralty='C3', x_first_seen='2026-10-30T00:00:00Z', x_last_seen=M.RECON_END,
    x_evidence_refs=['2/whois-2026-12-24.txt'],
    x_provenance=prov_block(['2/whois-2026-12-24.txt'], 'WHOIS/RDAP'),
))
KEY2ID['user:477454251@qq.com'] = USER_ID

# ---------------------------------------------------------------------------
# 8. Malware, actor, intrusion set, campaign
# ---------------------------------------------------------------------------
for m in M.MALWARE:
    key = m['key']
    samples = [KEY2ID['file:'+fk] for fk in {
        'mal-darksword-chain': ['file-weifile-cur','file-frame','file-rce-loader','file-rce-module','file-worker-184','file-worker-186','file-worker-187','file-mod-186','file-mod-187','file-sbx0','file-sbx1'],
        'mal-pe-worker': ['file-peworker-cur'],
        'mal-coruna-style': ['file-index-lt18','file-minjs'] + ['file-lt18-'+n[:12] for n,_,_ in MODULES],
    }.get(key, []) if ('file:'+fk) in KEY2ID]
    obj = v21.Malware(
        id=sid('malware', key), name=m['name'], description=m['description'],
        is_family=m['is_family'], malware_types=m['malware_types'], aliases=m.get('aliases') or [],
        first_seen=m['first_seen'], last_seen=m['last_seen'],
        kill_chain_phases=[{'kill_chain_name':'mitre-attack','phase_name':'execution'},{'kill_chain_name':'mitre-attack','phase_name':'command-and-control'},{'kill_chain_name':'mitre-attack','phase_name':'exfiltration'},{'kill_chain_name':'lockheed-martin-cyber-kill-chain','phase_name':'installation'}],
        sample_refs=samples, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs(m.get('tlp','amber+strict')),
        allow_custom=True, x_confidence=conf(m['admiralty']), x_admiralty=m['admiralty'], x_evidence_grade=grade(m['admiralty']), x_evidence_refs=m['evidence'], x_provenance=prov_block(m['evidence'], 'static analysis only; no execution'),
    )
    add(obj, key='mal:'+key)

actor = v21.ThreatActor(
    id=sid('threat-actor', M.ACTOR['key']), name=M.ACTOR['name'], description=M.ACTOR['description'],
    aliases=M.ACTOR['aliases'], threat_actor_types=M.ACTOR['types'], primary_motivation=M.ACTOR['primary_motivation'], goals=M.ACTOR['goals'],
    first_seen=M.ACTOR['first_seen'], last_seen=M.ACTOR['last_seen'], created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    object_marking_refs=tlp_refs('amber'), allow_custom=True, x_confidence=conf(M.ACTOR['admiralty']), x_admiralty=M.ACTOR['admiralty'], x_evidence_grade=grade(M.ACTOR['admiralty']),
    x_attribution_status='unattributed_tracking_label', x_public_attribution_context='GTIG (Mar 2026) names UNC6748/PARS Defense/UNC6353 as DarkSword users; Kaspersky/VirusTotal/Ohey describe resold Coruna/DarkSword ecosystem; no public report reviewed ties these to O.E.KI. Conflict/open attribution retained; not rewritten.',
    x_evidence_refs=M.ACTOR['evidence'], x_provenance=prov_block(M.ACTOR['evidence']),
)
add(actor, key='actor:oeki')

intr = v21.IntrusionSet(
    id=sid('intrusion-set', M.INTRUSION_SET['key']), name=M.INTRUSION_SET['name'], description=M.INTRUSION_SET['description'],
    aliases=M.INTRUSION_SET['aliases'], goals=M.INTRUSION_SET['goals'], primary_motivation=M.INTRUSION_SET['primary_motivation'],
    resource_level=M.INTRUSION_SET['resource_level'], sophistication=M.INTRUSION_SET['sophistication'],
    first_seen=M.INTRUSION_SET['first_seen'], last_seen=M.INTRUSION_SET['last_seen'], created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    object_marking_refs=tlp_refs('amber'), allow_custom=True, x_confidence=conf(M.INTRUSION_SET['admiralty']), x_admiralty=M.INTRUSION_SET['admiralty'], x_evidence_grade=grade(M.INTRUSION_SET['admiralty']),
    x_evidence_refs=M.INTRUSION_SET['evidence'], x_provenance=prov_block(M.INTRUSION_SET['evidence']),
)
add(intr, key='intrusion:oeki')

camp = v21.Campaign(
    id=sid('campaign', M.CAMPAIGN['key']), name=M.CAMPAIGN['name'], description=M.CAMPAIGN['description'],
    aliases=M.CAMPAIGN['aliases'], objective=M.CAMPAIGN['objective'],
    first_seen=M.CAMPAIGN['first_seen'], last_seen=M.CAMPAIGN['last_seen'], created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    object_marking_refs=tlp_refs('amber'), allow_custom=True, x_confidence=conf(M.CAMPAIGN['admiralty']), x_admiralty=M.CAMPAIGN['admiralty'], x_evidence_grade=grade(M.CAMPAIGN['admiralty']),
    x_evidence_refs=M.CAMPAIGN['evidence'], x_provenance=prov_block(M.CAMPAIGN['evidence']),
)
add(camp, key='campaign:oeki')

print('after certs/files/malware/actor:', len(ALL))
# ---------------------------------------------------------------------------
# 9. Indicators (blocklist / watchlist)
# ---------------------------------------------------------------------------
def file_or(hashes):
    return '[file:hashes.\'SHA-256\' = ' + " OR file:hashes.'SHA-256' = ".join(repr(h) for h in hashes) + ']'

IND_DEFS = [
    # --- C2 / delivery / shell / backend blocklist ---
    dict(key='ind-c2-37ole', name='C2 domain 37ole7no82xtgse.icu', pattern="[domain-name:value = '37ole7no82xtgse.icu']", target='c2-domains', category='blocklist', ioc='domain', first_seen='2026-10-23T05:48:17Z', admiralty='A1', note='Hardcoded C2 in pe_worker.js; shared-SAN with ryh0; block DNS/SNI/HTTP Host.'),
    dict(key='ind-c2-ryh0', name='C2 shared-SAN alternate domain ryh0o60i5lem3xs.icu', pattern="[domain-name:value = 'ryh0o60i5lem3xs.icu']", target='c2-domains', category='blocklist', ioc='domain', first_seen='2026-10-23T05:48:17Z', admiralty='A2', note='Not referenced in payload code; SAN alternate on shared C2 cert; resolves to same C2 IP. Block defensively.'),
    dict(key='ind-c2-admin', name='C2 operator admin host asfdgf.kjd-ptd.com', pattern="[domain-name:value = 'asfdgf.kjd-ptd.com']", target='c2-admin', category='blocklist', ioc='domain', first_seen='2026-10-31T10:38:27Z', admiralty='A1', note='Resolves to C2 IP; /adm TOTP-protected operator console.'),
    dict(key='ind-c2-kjd', name='Probable C2 management domain kjd-ptd.com', pattern="[domain-name:value = 'kjd-ptd.com']", target='c2-kjd', category='blocklist', ioc='domain', first_seen='2026-08-20T02:34:01Z', admiralty='A1', note='Apex non-resolving; block apex + subdomains; link to C2 strong, exact role inferred.'),
    dict(key='ind-del-tf', name='Delivery host tf.dzhkfz.cn', pattern="[domain-name:value = 'tf.dzhkfz.cn']", target='del-tf', category='blocklist', ioc='domain', first_seen='2026-10-29T01:58:40Z', admiralty='A1', note='Active O.E.KI chain delivery; HTTPS and plain HTTP.'),
    dict(key='ind-del-ttfs', name='Delivery host ttfs.wtyubz.top', pattern="[domain-name:value = 'ttfs.wtyubz.top']", target='del-ttfs', category='blocklist', ioc='domain', first_seen='2026-12-17T06:55:10Z', admiralty='A1', note='Current default O.E.KI delivery for 7/8 landing pages; HTTPS and plain HTTP.'),
    dict(key='ind-shell-dzhkfz', name='Shell/delivery parent dzhkfz.cn', pattern="[domain-name:value = 'dzhkfz.cn']", target='shell-dzhkfz', category='blocklist', ioc='domain', first_seen='2025-07-08T00:00:00Z', admiralty='A1', note='Adversary shell-company domain; block apex + subdomains (CDN edge is shared; block hostnames, not edge IPs).'),
    dict(key='ind-shell-wtyubz', name='Shell/delivery parent wtyubz.top', pattern="[domain-name:value = 'wtyubz.top']", target='shell-wtyubz', category='blocklist', ioc='domain', first_seen='2026-08-04T05:35:34Z', admiralty='A1', note='Reactivated shell-company domain; parent of ttfs delivery and beian; block apex + subdomains.'),
    dict(key='ind-shell-hsykfz', name='Shell/backend domain hsykfz.cn', pattern="[domain-name:value = 'hsykfz.cn']", target='shell-hsykfz', category='blocklist', ioc='domain', first_seen='2026-05-20T09:53:42Z', admiralty='A1', note='Shell-company domain with GVA/TSDD/MinIO/MySQL backend subdomains.'),
    dict(key='ind-shell-shebvb', name='Shell/backend domain shebvb.cn', pattern="[domain-name:value = 'shebvb.cn']", target='shell-shebvb', category='blocklist', ioc='domain', first_seen='2026-05-20T10:00:54Z', admiralty='A1', note='Shell-company domain with GVA/TSDD/MinIO/MySQL backend subdomains.'),
    dict(key='ind-shell-zxcmnbd', name='Shell-company domain zxcmnbd.top', pattern="[domain-name:value = 'zxcmnbd.top']", target='shell-zxcmnbd', category='blocklist', ioc='domain', first_seen='2025-10-24T00:00:00Z', admiralty='A2', note='Shell-company domain; beian page only observed 2026-12-25; block as supporting domain.'),
    dict(key='ind-shell-wewrt', name='Shell-company domain wewrt.top', pattern="[domain-name:value = 'wewrt.top']", target='shell-wewrt', category='blocklist', ioc='domain', first_seen='2025-12-24T00:00:00Z', admiralty='A2', note='Shell-company domain; beian + sqcdn; block as supporting domain.'),
    dict(key='ind-shell-ajhsftee', name='Shell-company domain ajhsftee.top', pattern="[domain-name:value = 'ajhsftee.top']", target='shell-ajhsftee', category='blocklist', ioc='domain', first_seen='2025-12-18T00:00:00Z', admiralty='A2', note='Shell-company domain; beian.ajhsftee.top on 95.40.1.80; block as supporting domain.'),
    dict(key='ind-gepvh', name='Purpose-built lure domain gepvh.com (0/49646-video.html anchor)', pattern="[domain-name:value = 'gepvh.com']", target='gepvh', category='blocklist', ioc='domain', first_seen='2026-09-07T13:30:48Z', admiralty='A2', note='Created 2026-09-07; adult single-video/Telegram lure with hidden iframe; no legitimate content observed. Block domain/page; review if evidence of third-party ownership emerges.'),
    dict(key='ind-gepvh-url', name='Anchor lure URL https://gepvh.com/49646/video.html', pattern="[url:value = 'https://gepvh.com/49646/video.html']", target='gepvh', category='blocklist', ioc='url', first_seen='2026-10-30T11:24:56Z', admiralty='A1', note='0/49646-video.html live page; hidden iframe to tf.dzhkfz.cn.'),
    dict(key='ind-tf-weifile', name='O.E.KI weifile URL on tf', pattern="[url:value = 'https://tf.dzhkfz.cn/channel/O.E.KI/weifile/weifile.html']", target='del-tf', category='blocklist', ioc='url', first_seen='2026-10-29T01:58:40Z', admiralty='A1', note='Hidden iframe target from gepvh.'),
    dict(key='ind-ttfs-weifile', name='O.E.KI weifile URL on ttfs', pattern="[url:value = 'https://ttfs.wtyubz.top/channel/O.E.KI/weifile/weifile.html']", target='del-ttfs', category='blocklist', ioc='url', first_seen='2026-12-24T05:45:00Z', admiralty='A1', note='Hidden iframe target from 7 landing pages.'),
    dict(key='ind-c2-beacon', name='C2 beacon endpoint', pattern="[url:value = 'https://37ole7no82xtgse.icu/beacon']", target='c2-domains', category='blocklist', ioc='url', first_seen='2026-10-29T00:00:00Z', admiralty='A1', note='POST JSON device beacon; GET returns 405.'),
    dict(key='ind-c2-result', name='C2 result/exfil endpoint', pattern="[url:value = 'https://37ole7no82xtgse.icu/result']", target='c2-domains', category='blocklist', ioc='url', first_seen='2026-10-29T00:00:00Z', admiralty='A1', note='POST JSON/base64 results and file chunks.'),
    dict(key='ind-c2-kbd', name='C2 keyboard/wallet-password endpoint', pattern="[url:value = 'https://37ole7no82xtgse.icu/kbd']", target='c2-domains', category='blocklist', ioc='url', first_seen='2026-10-29T00:00:00Z', admiralty='A1', note='POST reportAppPwd/kbd_hello data.'),
    dict(key='ind-admin-login', name='Operator console login URL', pattern="[url:value = 'https://asfdgf.kjd-ptd.com/adm/login']", target='c2-admin', category='blocklist', ioc='url', first_seen='2026-12-25T15:50:29Z', admiralty='A1', note='/adm TOTP-protected operator console; do not interact further.'),
    dict(key='ind-url-pattern-weifile', name='O.E.KI weifile channel URL pattern', pattern="[url:value MATCHES '.*/channel/[A-Z]\\.[A-Z]\\.[A-Z]{2}/weifile/weifile\\.html.*']", target='cluster-delivery', category='blocklist', ioc='url-pattern', first_seen='2026-10-29T00:00:00Z', admiralty='A2', note='Channel is client-side and server does not validate channel; any /channel/X.Y.ZZ/weifile/weifile.html serves the weifile.'),
    dict(key='ind-url-pattern-chain', name='O.E.KI next-chain path pattern', pattern="[url:value MATCHES '.*/next-chain/(frame\\.html|rce_loader\\.js|pe_worker\\.js|sbx0_main_18\\.4\\.js|sbx1_main\\.js).*']", target='cluster-delivery', category='blocklist', ioc='url-pattern', first_seen='2026-10-29T00:00:00Z', admiralty='A1', note='Delivery chain paths; shared with adjacent same-kit/J.I.N2 deployments for frame/rce_loader, so use as hunt/detection signal.'),
    # --- IP blocklist ---
    dict(key='ind-ip-c2', name='C2 IP 3.0.239.81', pattern="[ipv4-addr:value = '3.0.239.81']", target='c2-ip', category='blocklist', ioc='ipv4', first_seen='2026-10-29T00:00:00Z', admiralty='A2', note='AWS EC2 ap-southeast-1; dedicated at observation; block with expiry/review because cloud IPs may be reassigned.'),
    dict(key='ind-ip-hsykfz-main', name='Backend IP 119.13.90.233', pattern="[ipv4-addr:value = '119.13.90.233']", target='be-hsykfz-main', category='blocklist', ioc='ipv4', first_seen='2026-11-16T05:18:14Z', admiralty='A2', note='Huawei Cloud ECS; admin-main/back-main.hsykfz.cn; GVA/MySQL/Go-8888.'),
    dict(key='ind-ip-hsykfz-sha', name='Backend IP 94.74.105.12', pattern="[ipv4-addr:value = '94.74.105.12']", target='be-hsykfz-sha', category='blocklist', ioc='ipv4', first_seen='2026-11-16T07:09:14Z', admiralty='A2', note='Huawei Cloud ECS; admin/back/file-sh-a.hsykfz.cn; MinIO/MySQL/TSDD.'),
    dict(key='ind-ip-shebvb-main', name='Backend IP 119.13.125.119', pattern="[ipv4-addr:value = '119.13.125.119']", target='be-shebvb-main', category='blocklist', ioc='ipv4', first_seen='2026-12-17T20:56:23Z', admiralty='A2', note='Huawei Cloud ECS; admin-main/back-main.shebvb.cn; GVA/MySQL/Go-8888.'),
    dict(key='ind-ip-shebvb-sha', name='Backend IP 94.74.125.84', pattern="[ipv4-addr:value = '94.74.125.84']", target='be-shebvb-sha', category='blocklist', ioc='ipv4', first_seen='2026-12-17T21:21:51Z', admiralty='A2', note='Huawei Cloud ECS; admin/back/file-sh-a.shebvb.cn; MinIO/MySQL/TSDD.'),
    dict(key='ind-ip-ajhsftee', name='Beian host IP 95.40.1.80', pattern="[ipv4-addr:value = '95.40.1.80']", target='be-ajhsftee-95', category='blocklist', ioc='ipv4', first_seen='2026-12-06T23:29:48Z', admiralty='B2', note='AWS ap-east-1 EC2, dedicated per passive data; beian.ajhsftee.top; block with review.'),
    # --- landing watchlist ---
    dict(key='ind-99vv89', name='99vv89.com (injected landing; watchlist)', pattern="[domain-name:value = '99vv89.com']", target='99vv89', category='watchlist', ioc='domain', first_seen='2023-09-19T12:33:13Z', admiralty='B2', note='Adult/gambling site with server-rendered hidden O.E.KI iframe; repo/iocs not explicit on ownership; prefer page/iframe-level blocking, do not block whole site blindly.'),
    dict(key='ind-99vv82', name='99vv82.com (injected landing; watchlist)', pattern="[domain-name:value = '99vv82.com']", target='99vv82', category='watchlist', ioc='domain', first_seen='2023-09-19T12:33:09Z', admiralty='B2', note='Adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist for URL/iframe alerts.'),
    dict(key='ind-qyul30', name='qyul30.com (injected landing; watchlist)', pattern="[domain-name:value = 'qyul30.com']", target='qyul30', category='watchlist', ioc='domain', first_seen='2026-04-19T11:49:31Z', admiralty='B2', note='青娱乐 adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist.'),
    dict(key='ind-99jj16', name='99jj16.com (injected landing; watchlist)', pattern="[domain-name:value = '99jj16.com']", target='99jj16', category='watchlist', ioc='domain', first_seen='2025-11-20T15:35:49Z', admiralty='B2', note='久久热 adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist.'),
    dict(key='ind-qyl0016', name='qyl0016.com (injected landing; watchlist)', pattern="[domain-name:value = 'qyl0016.com']", target='qyl0016', category='watchlist', ioc='domain', first_seen='2024-12-10T09:35:49Z', admiralty='B2', note='青娱乐 adult/gambling site with hidden O.E.KI iframe; ownership unresolved; watchlist.'),
    dict(key='ind-99re', name='99re.me (injected landing; watchlist, repo says not attacker-owned)', pattern="[domain-name:value = '99re.me']", target='99re', category='watchlist', ioc='domain', first_seen='2021-09-02T20:51:23Z', admiralty='B2', note='Repo states not attacker-owned; adult/gambling site with hidden iframe; watchlist/URL-level block only.'),
    dict(key='ind-zgg77', name='zgg77.com (injected landing; watchlist, repo says not attacker-owned)', pattern="[domain-name:value = 'zgg77.com']", target='zgg77', category='watchlist', ioc='domain', first_seen='2023-03-29T07:16:20Z', admiralty='B2', note='Repo states not attacker-owned; YJizz adult/gambling site with hidden iframe; watchlist/URL-level block only.'),
    # --- legacy/retired/shared watchlist ---
    dict(key='ind-sddfgth', name='sddfgth.top (expired/autoRenew/parked; watchlist)', pattern="[domain-name:value = 'sddfgth.top']", target='shell-sddfgth', category='watchlist', ioc='domain', first_seen='2025-12-24T01:17:35Z', admiralty='A2', note='Lapsed 2026-12-24 01:17Z; autoRenewPeriod + expired.hichina.com parking on 2026-12-25; not serving campaign content; monitor for re-registration/revival.'),
    dict(key='ind-ip-c2-54', name='Historical C2 IP 54.254.139.54 (watchlist)', pattern="[ipv4-addr:value = '54.254.139.54']", target='c2-54', category='watchlist', ioc='ipv4', first_seen='2026-10-29T00:00:00Z', admiralty='B2', note='Historical C2 IP from baseline; no passive data; ports filtered; watchlist only.'),
    dict(key='ind-ip-sgx', name='Shared host 18.162.152.59 (watchlist, do NOT block IP)', pattern="[ipv4-addr:value = '18.162.152.59']", target='be-sgx', category='watchlist', ioc='ipv4', first_seen='2026-11-20T05:49:46Z', admiralty='B2', note='Shared AWS ap-east-1 host with many unrelated domains; hostname sgx.hsykfz.cn watchlist; do not block the IP.'),
    dict(key='ind-ip-99vv89-origin', name='Shared origin 64.32.9.195 (watchlist, do NOT block IP)', pattern="[ipv4-addr:value = '64.32.9.195']", target='99vv89', category='watchlist', ioc='ipv4', first_seen='2026-10-29T00:00:00Z', admiralty='B2', note='Sharktech shared hosting; default vhost 301 -> 99re.eth.limo; do not block whole IP.'),
    dict(key='ind-ip-99re-origin', name='Shared origin 170.178.180.235 (watchlist, do NOT block IP)', pattern="[ipv4-addr:value = '170.178.180.235']", target='99re', category='watchlist', ioc='ipv4', first_seen='2026-10-29T00:00:00Z', admiralty='B2', note='Sharktech shared hosting; default vhost 301 -> 99re.eth.limo; do not block whole IP.'),
    # --- cert/email/analytics watchlist ---
    dict(key='ind-cert-c2', name='C2 leaf certificate SHA-256 (shared SAN)', pattern="[x509-certificate:hashes.'SHA-256' = '49b6e878a5629ace10e5ba1f49ed35d80c2c5c924b207d6828e88d4d9f1360cf']", target='c2-domains', category='watchlist', ioc='x509', first_seen='2026-12-22T16:05:50Z', admiralty='A1', note='Current C2 shared cert; correlation/TLS pinning/CT monitoring; rotates ~90 days.'),
    dict(key='ind-email-477454251', name='Shared WHOIS registrant email 477454251@qq.com', pattern="[email-addr:value = '477454251@qq.com']", target='cluster-shell', category='watchlist', ioc='email', first_seen='2026-10-30T00:00:00Z', admiralty='B3', note='Shared registrant/agency contact for dzhkfz/hsykfz/shebvb; also zqykfz.cn; not unique person ID; correlation only.'),
    dict(key='ind-url-baidu-335', name='gepvh added Baidu analytics ID URL', pattern="[url:value = 'https://hm.baidu.com/hm.js?335d2e54c2fbe9b26c1879b61153d5b3']", target='gepvh', category='watchlist', ioc='url', first_seen='2026-12-25T15:50:16Z', admiralty='A1', note='Added to live gepvh page <head> and root; template fingerprint; shared Baidu service, not unique alone.'),
    dict(key='ind-url-baidu-33e', name='gepvh original Baidu analytics ID URL', pattern="[url:value = 'https://hm.baidu.com/hm.js?33efb4c14f5b9c52d0c897363a70189f']", target='gepvh', category='watchlist', ioc='url', first_seen='2026-10-30T11:24:56Z', admiralty='A1', note='Present in repo baseline and live gepvh page; template fingerprint.'),
]

# file hash indicators
FILE_IND = [
    ('ind-file-peworker-cur','pe_worker.js current SHA-256',['ba3ff8722274748ab8bf6fdaa0bcb8efbe75c0b862099bd11f89c0e3b59f746a'],'mal:mal-pe-worker','blocklist','Current C2 agent (C2_AGENT_VERSION 1.0.56; LM 2026-12-23).', '2026-12-23T10:47:07Z','A1'),
    ('ind-file-peworker-base','pe_worker.js baseline SHA-256',['9c9a6f0a32a776c31c81e30fc106fd4a04a49525060a59b3585a52d367e821ed'],'mal:mal-pe-worker','watchlist','Baseline Oct build (historical).','2026-10-23T06:35:23Z','A2'),
    ('ind-file-weifile-cur','weifile.html current SHA-256',['cbd2c4cd48e0f1ed78b598274ffcf82884886d160a6b1c8d7fecb1861ffd6182'],'mal:mal-darksword-chain','blocklist','Current O.E.KI weifile; also delivery HTML.','2026-11-05T08:39:20Z','A1'),
    ('ind-file-frame','frame.html SHA-256',['62fd9708c4d651de502ac7aa2524d66bfe83ec081e60b6382343b38f6aeeb5d5'],'mal:mal-darksword-chain','blocklist','Gofun-style frame gate; identical to J.I.N2 frame (kit-level).','2026-09-25T08:47:05Z','A1'),
    ('ind-file-rce-loader','rce_loader.js SHA-256',['ef401bdb3c1164e1b30e3e6754a05e7d2f77deee256c209803086a34ac851b49'],'mal:mal-darksword-chain','blocklist','iOS18 DarkSword loader; 18.4.0-18.7.2 LIVE.','2026-10-14T17:02:47Z','A1'),
    ('ind-file-rce-module','rce_module.js SHA-256',['835b11f9a333d382a17e8006afe9729237f2c65ad25742502e04e2a43d432ad2'],'mal:mal-darksword-chain','blocklist','iOS18 rce_module.js.','2026-10-14T17:02:47Z','A1'),
    ('ind-file-workers','rce_worker_18.{4,6,7}.js SHA-256 (group)',['c531d1856b9d4ad5f33fdb764e43c73358401bce320eac6be073568e7f30f936','8399c833d3c745a1e0d3e67d5078fa6487bf7bf354ecdbca6fe8ff1d5393d5e8','72a591326ddc5ed0d7726ad4daadf7a5928818a77287ff32f540fa39d25a884a'],'mal:mal-darksword-chain','blocklist','iOS18 workers; first stage fetches sbx0_main_18.4.js.','2026-10-10T21:22:36Z','A1'),
    ('ind-file-sbx','sbx0_main_18.4.js + sbx1_main.js SHA-256 (group)',['a5ca944459c08038bfabf7ddbfc6ec2505ef0dc22b987569ed295f7378f30d59','1be07adc4aca0741282a7d1cc442f28d6e7a693d09e42f3214bed81eaa1b2767'],'mal:mal-darksword-chain','blocklist','Newly found hidden iOS18 stages; fetch pe_worker.js; {{LPE_64BITE}} placeholder.','2026-09-25T08:47:04Z','A1'),
    ('ind-file-index-lt18','index.js iOS<18 loader SHA-256',['65f36adef5e3dbbe2dbd81be62085555d8c629dcde581dd809810801db831346'],'mal:mal-coruna-style','blocklist','iOS<18 Coruna-style loader; token cecd08aa6ff548c2.','2026-09-25T08:47:55Z','A1'),
    ('ind-file-minjs','7a7d...min.js SHA-256',['c46f10963abb667af65d53e9b1d867ae8f8e0243de5ca45dd5ead3931dd61056'],'mal:mal-coruna-style','blocklist','High-entropy 1,320 B asset; role unresolved; LM 2026-12-17.','2026-12-17T08:34:14Z','A1'),
    ('ind-file-lt18-modules','iOS<18 13 hashed modules SHA-256 (group)',[h for _,_,h in MODULES],'mal:mal-coruna-style','blocklist','13 SHA-256-derived modules fetched from weifile dir; WebKit/JSC exploit artifacts; no C2 URL.','2026-09-25T08:47:55Z','A1'),
]
for key, name, hs, target, cat, note, fs, adm in FILE_IND:
    IND_DEFS.append(dict(key=key, name=name, pattern=file_or(hs), target=target, category=cat, ioc='sha256', first_seen=fs, admiralty=adm, note=note))

def fixpat(p):
    # STIX pattern string literals require escaped backslashes in MATCHES regexes
    return p.replace(chr(92)+'.', chr(92)*2+'.')

INDICATORS = {}
for d in IND_DEFS:
    code = d.get('admiralty','A2'); cat = d['category']
    iid = sid('indicator', d['key'])
    obj = v21.Indicator(
        id=iid, name=d['name'], description=d.get('note',''), pattern=fixpat(d['pattern']), pattern_type='stix',
        indicator_types=['malicious-activity'] if cat == 'blocklist' else ['anomalous-activity'],
        valid_from=d.get('first_seen'), created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs('amber'),
        confidence=conf(code), kill_chain_phases=[{'kill_chain_name':'mitre-attack','phase_name':'command-and-control'}] if d['target'] in ('c2-domains','c2-ip','c2-54','c2-admin','c2-kjd') else [{'kill_chain_name':'mitre-attack','phase_name':'resource-development'}],
        allow_custom=True, x_ioc_type=d['ioc'], x_blocklist_category=cat, x_target_ref=KEY2ID.get(d['target'], ATTACK2ID.get(d['target'], '')),
        x_target_key=d['target'], x_note=d.get('note',''), x_first_seen=d.get('first_seen'), x_last_seen=M.RECON_END,
        x_status='active' if d.get('first_seen','') and d['target'] not in ('shell-sddfgth','c2-54') else 'historical/parked',
        x_admiralty=code, x_evidence_grade=grade(code), x_confidence=conf(code),
        x_evidence_refs=['3/evidence/derived/lead-notes.md','3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md','3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/derived/ct-osint.md'],
        x_provenance=prov_block(['3/evidence/derived/lead-notes.md','3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md','3/evidence/derived/dns-observations-2026-12-25.json'], 'synthesis of repo + active recon; pattern validated'),
    )
    add(obj, key='ind:'+d['key'])
    INDICATORS[d['key']] = obj
    PROV_ROWS.append(dict(object_id=iid, object_type='indicator', field='pattern', value=d['pattern'], source='synthesis / direct observation', method='STIX pattern (validated)', collected_at=M.BASE_TIME, evidence=d.get('note',''), evidence_grade=grade(code), admiralty=code, confidence=conf(code)))
    PROV_ROWS.append(dict(object_id=iid, object_type='indicator', field='x_blocklist_category', value=cat, source='analyst classification', method='blocklist/watchlist rule in report 5.2', collected_at=M.BASE_TIME, evidence='report section 11', evidence_grade='multi_source_agreement', admiralty='B2', confidence=83))

print('indicators:', len(INDICATORS))
# ---------------------------------------------------------------------------
# 10. Relationships (SROs)
# ---------------------------------------------------------------------------
def resolve(x):
    if not x: raise KeyError('empty ref')
    if x.startswith('attp:'): return ATTACK2ID[x[5:]]
    if x in KEY2ID: return KEY2ID[x]
    if x in ATTACK2ID: return ATTACK2ID[x]
    if x in ('campaign:oeki','intrusion:oeki','actor:oeki'): return KEY2ID[x]
    if x.startswith(('infrastructure--','domain-name--','ipv4-addr--','ipv6-addr--','url--','x509-certificate--','file--','malware--','campaign--','intrusion-set--','threat-actor--','indicator--','attack-pattern--','email-addr--','user-account--','autonomous-system--','relationship--')): return x
    raise KeyError('cannot resolve '+str(x))

REL_IDS = {}
def rel(rtype, src, dst, code='A2', evidence=None, desc='', tlp='amber', key=None):
    s = resolve(src); t = resolve(dst)
    rid = sid('relationship', key or f'{rtype}|{s}|{t}')
    if rid in ALL: return rid
    c = conf(code)
    obj = v21.Relationship(
        id=rid, relationship_type=rtype, source_ref=s, target_ref=t, description=desc,
        confidence=c, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=tlp_refs(tlp), allow_custom=True,
        x_admiralty=code, x_evidence_grade=grade(code), x_evidence_refs=evidence or [],
        x_provenance=prov_block(evidence or [], 'graph edge derived from cited evidence'),
    )
    add(obj)
    PROV_ROWS.append(dict(object_id=rid, object_type='relationship', field='relationship_type', value=f'{rtype} ({s} -> {t})', source='graph synthesis', method='edge from evidence chain', collected_at=M.BASE_TIME, evidence='; '.join((evidence or [])[:4]), evidence_grade=grade(code), admiralty=code, confidence=c))
    return rid

# 10.1 cluster hierarchy and membership
for c in M.CLUSTERS:
    for m in c['members']:
        rel('consists-of', c['key'], m, 'A2', evidence=['3/evidence/derived/lead-notes.md','README.md','2/ANALYSIS.md'], desc=f"{c['name']} consists of {m}")

# 10.2 node/cluster consists-of domain/IP/URL/cert
for dkey,(val, node_key, role, fs, ls, cat) in M.DOMAINS.items():
    rel('consists-of', node_key, 'domain:'+dkey, 'A2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json','2/dns-2026-12-24.txt'], desc=f'{node_key} includes domain {val} ({role})')
for key,(val, node_key, role, fs, ls, cat, asn, asn_name, hosting) in list(M.IPS.items()) + list(M.EXTRA_IPS.items()):
    if node_key in KEY2ID:
        rel('consists-of', node_key, 'ip:'+key, 'A2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'], desc=f'{node_key} includes IP {val} ({role})')
for val, node_key, role, cat in M.IPV6S:
    rel('consists-of', node_key, 'ipv6:'+val, 'A2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json'], desc=f'{node_key} resolves to shared Cloudflare IPv6 {val}')
for key,(val, node_key, role, fs, ls, cat) in list(M.URLS.items()) + list(EXTRA_URLS.items()):
    rel('consists-of', node_key, 'url:'+key, 'A2', evidence=['3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md'], desc=f'{node_key} includes URL {val} ({role})')
for node_key, cids in CERTS_BY_NODE.items():
    for cid in cids:
        rel('consists-of', node_key, cid, 'A1', evidence=['3/evidence/derived/cert-catalog-2026-12-25.json','2/tls-2026-12-24.txt','3/evidence/tls/'], desc=f'{node_key} uses certificate {cid}')
        # attach cert to parent cluster too
        cl = next((n['cluster'] for n in M.NODES if n['key']==node_key), None)
        if cl: rel('consists-of', cl, cid, 'A2', evidence=['3/evidence/derived/cert-catalog-2026-12-25.json'], desc=f'{cl} certificate inventory includes {cid}')

# 10.3 resolves-to + belongs-to + CNAME
IPV6_KEY_MAP = {'ipv6-cf-gepvh-1':'2606:4700:3037::ac43:9241','ipv6-cf-gepvh-2':'2606:4700:3032::6815:51c8','ipv6-cf-zgg77':'2606:4700:3036::6815:1c07'}
for dkey, targets in M.RESOLVE_TRUE.items():
    for tk in targets:
        if tk.startswith('ipv6-cf'):
            dst = 'ipv6:'+IPV6_KEY_MAP[tk]
        else:
            dst = 'ip:'+tk
        rel('resolves-to', 'domain:'+dkey, dst, 'A2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json','2/dns-2026-12-24.txt'], desc=f'{dkey} resolves to {tk} (2026-12-25 DoH/dig; CDN answers resolver-dependent where shared)')
for key,(val, node_key, role, fs, ls, cat, asn, asn_name, hosting) in list(M.IPS.items()) + list(M.EXTRA_IPS.items()):
    if asn and ('asn:'+str(asn)) in KEY2ID:
        rel('belongs-to', 'ip:'+key, 'asn:'+str(asn), 'A1', evidence=['3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'], desc=f'{val} announced by AS{asn} {asn_name}')
for val, node_key, role, cat in M.IPV6S:
    rel('belongs-to', 'ipv6:'+val, 'asn:13335', 'A2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'], desc=f'{val} Cloudflare anycast (AS13335)')

# 10.4 communicates-with: redirect/iframe/chain/C2
lure_to_del = {'gepvh':'del-tf','99vv89':'del-ttfs','99vv82':'del-ttfs','qyul30':'del-ttfs','99jj16':'del-ttfs','qyl0016':'del-ttfs','99re':'del-ttfs','zgg77':'del-ttfs'}
for ln, dn in lure_to_del.items():
    iframe_url = 'url:url-gepvh-iframe' if ln == 'gepvh' else 'url:url-ttfs-weifile'
    ev = ['0/49646-video.html','3/evidence/opsec/lure/gepvh-49646-video.html'] if ln == 'gepvh' else ['3/evidence/derived/http-lure.md', f'3/evidence/http/lure/pages/{ln}_root.html']
    rel('communicates-with', ln, dn, 'A1', evidence=ev, desc=f'{ln} hidden server-rendered iframe loads O.E.KI weifile from {dn}')
    rel('communicates-with', ln, iframe_url, 'A1', evidence=ev, desc=f'{ln} iframe src points to O.E.KI weifile URL')

for base, host in [('tf','del-tf'),('ttfs','del-ttfs')]:
    for ukey in ['url-'+base+'-weifile','url-'+base+'-frame-base','url-'+base+'-frame','url-'+base+'-loader','url-'+base+'-peworker','url-'+base+'-index-lt18','url-'+base+'-minjs','url-'+base+'-sbx0','url-'+base+'-sbx1']:
        if ('url:'+ukey) in KEY2ID:
            rel('communicates-with', host, 'url:'+ukey, 'A2', evidence=['3/evidence/derived/payload-analysis.md','3/evidence/derived/http-lure.md'], desc=f'{host} serves / redirects to {ukey}')
    for ukey in ['url-tf-rce-module','url-tf-rce-worker-184','url-tf-rce-worker-186','url-tf-rce-worker-187']:
        if host == 'del-tf' and ('url:'+ukey) in KEY2ID:
            rel('communicates-with', host, 'url:'+ukey, 'A2', evidence=['3/evidence/derived/payload-analysis.md'], desc=f'{host} serves {ukey}')
    http_url = 'url-tf-http-weifile' if host == 'del-tf' else 'url-ttfs-http-weifile'
    if ('url:'+http_url) in KEY2ID:
        rel('communicates-with', host, 'url:'+http_url, 'A2', evidence=['3/evidence/derived/http-lure.md'], desc='plain HTTP serves same chain bytes without redirect (HTTPS-only block bypassable)')

for ukey in ['url-c2-beacon','url-c2-result','url-c2-kbd','url-c2-war','url-c2-p','url-c2-u','url-c2-a','url-c2-event','url-c2-nb','url-c2-tg','url-c2-wp']:
    rel('communicates-with', 'c2-domains', 'url:'+ukey, 'A1', evidence=['3/evidence/derived/payload-analysis.md','3/evidence/opsec/c2/c2-get-probes-2026-12-25.json'], desc=f'C2 host serves endpoint {ukey}; pe_worker.js posts here')
rel('communicates-with', 'c2-admin', 'url:url-admin-root', 'A1', evidence=['3/evidence/opsec/c2/asfdgf-adm-login.html'], desc='asfdgf root redirects to /adm')
rel('communicates-with', 'c2-admin', 'url:url-admin-login', 'A1', evidence=['3/evidence/opsec/c2/asfdgf-adm-login.html'], desc='operator login form at /adm/login (TOTP)')
rel('communicates-with', 'mal:mal-pe-worker', 'c2-domains', 'A2', evidence=['3/evidence/derived/payload-analysis.md'], desc='pe_worker.js hardcodes https://37ole7no82xtgse.icu/beacon,/result,/kbd,/war,/p,/u,/a,/event,/nb,/api/tg/t,/api/wp/t')
rel('communicates-with', 'mal:mal-pe-worker', 'c2-ip', 'A2', evidence=['3/evidence/derived/payload-analysis.md','3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json'], desc='C2 hostname resolves to 3.0.239.81; TLS connection with chain validation disabled')
rel('communicates-with', 'mal:mal-coruna-style', 'del-tf', 'B2', evidence=['3/evidence/derived/payload-analysis.md'], desc='iOS<18 branch loads 13 SHA-256-derived modules from the weifile directory on the delivery host; no external C2 URL recovered')
rel('communicates-with', 'mal:mal-coruna-style', 'del-ttfs', 'B2', evidence=['3/evidence/derived/payload-analysis.md'], desc='iOS<18 branch loads 13 SHA-256-derived modules from the weifile directory on the delivery host; no external C2 URL recovered')

# 10.5 controls
for tgt, code in [('c2-domains','B3'),('c2-ip','B3'),('c2-kjd','B3')]:
    rel('controls', 'c2-admin', tgt, code, evidence=['3/evidence/opsec/c2/asfdgf-adm-login.html','3/evidence/opsec/c2/asfdgf-adm.css','3/evidence/derived/lead-notes.md'], desc='Operator admin console /adm on C2 IP; CSS themes --coruna/--ds/--ios18/--sdk and shell/wallet/locked-device/photo management classes; role inference')
rel('controls', 'c2-kjd', 'c2-admin', 'B2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/derived/lead-notes.md'], desc='kjd-ptd.com hosts asfdgf.kjd-ptd.com on C2 IP')
for parent, children in [
    ('shell-hsykfz',['be-hsykfz-main','be-hsykfz-sha']),
    ('shell-shebvb',['be-shebvb-main','be-shebvb-sha']),
    ('shell-wewrt',['be-sqcdn']),
    ('shell-ajhsftee',['be-ajhsftee-95']),
    ('shell-dzhkfz',['del-tf']),
    ('shell-wtyubz',['del-ttfs']),
]:
    for ch in children:
        rel('controls', parent, ch, 'B2', evidence=['3/evidence/derived/dns-observations-2026-12-25.json','3/evidence/opsec/beian/summary.md','2/new_certs-2026-12-24.csv'], desc=f'{parent} is the shell/parent domain controlling or hosting {ch} (DNS/cert/role)')

# 10.6 uses / attributed-to
for tgt in ['cluster-all','cluster-lure','cluster-delivery','cluster-c2','cluster-shell','mal:mal-darksword-chain','mal:mal-pe-worker','mal:mal-coruna-style','gepvh','99vv89','99vv82','qyul30','99jj16','qyl0016','99re','zgg77','del-tf','del-ttfs','c2-domains','c2-ip','c2-admin','c2-kjd','shell-dzhkfz','shell-wtyubz','shell-hsykfz','shell-shebvb','shell-zxcmnbd','shell-wewrt','shell-ajhsftee']:
    rel('uses', 'campaign:oeki', tgt, 'A2', evidence=['0/49646-video.html','3/evidence/derived/lead-notes.md','3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md'], desc=f'O.E.KI campaign uses {tgt}')
for tgt in ['cluster-all','cluster-lure','cluster-delivery','cluster-c2','cluster-shell','mal:mal-darksword-chain','mal:mal-pe-worker','mal:mal-coruna-style']:
    rel('uses', 'intrusion:oeki', tgt, 'B2', evidence=['README.md','2/ANALYSIS.md','3/evidence/derived/lead-notes.md'], desc=f'O.E.KI intrusion set uses {tgt} (tracking construct)')
    rel('uses', 'actor:oeki', tgt, 'B2', evidence=['README.md','2/ANALYSIS.md','3/evidence/derived/lead-notes.md'], desc=f'O.E.KI actor uses {tgt} (tracking construct)')
rel('attributed-to', 'campaign:oeki', 'intrusion:oeki', 'B2', evidence=['README.md','2/ANALYSIS.md','3/evidence/derived/lead-notes.md'], desc='Campaign attributed to the O.E.KI operation cluster (tracking label; no named group attribution)')
rel('attributed-to', 'campaign:oeki', 'actor:oeki', 'B2', evidence=['README.md','2/ANALYSIS.md'], desc='Campaign attributed to O.E.KI actor tracking label; public group attribution unresolved/conflicting')
rel('attributed-to', 'intrusion:oeki', 'actor:oeki', 'B2', evidence=['README.md','2/ANALYSIS.md'], desc='Intrusion set attributed to O.E.KI actor tracking label')

# attack pattern usage / tagging
for (tid, name, tactic, desc, status, confv, adm, evidence) in M.ATTACK_PATTERNS:
    if status in ('used','unconfirmed'):
        code = 'A1' if adm == 'A1' else adm
        rel('uses', 'campaign:oeki', 'attp:'+tid, code, evidence=evidence, desc=f'Campaign uses ATT&CK {tid} ({name}) — status={status}; confidence per evidence')
    if status == 'used':
        rel('uses', 'intrusion:oeki', 'attp:'+tid, 'B2', evidence=evidence, desc=f'Intrusion set uses ATT&CK {tid} ({name})')
        rel('uses', 'actor:oeki', 'attp:'+tid, 'B2', evidence=evidence, desc=f'Actor uses ATT&CK {tid} ({name})')

# 10.7 hosts / delivers
for key, name, sha, size, mime, role, mal_key, hosts, lm in FILE_DEFS:
    for h in hosts:
        rel('hosts', h, 'file:'+key, 'A1', evidence=['3/evidence/derived/payload-analysis.md','3/evidence/derived/http-lure.md','3/evidence/payloads/payload-manifest-2026-12-25.csv'], desc=f'{h} hosts {name} (SHA-256 {sha[:12]}...)')
    if mal_key:
        rel('delivers', 'cluster-delivery', 'mal:'+mal_key, 'A1', evidence=['3/evidence/derived/payload-analysis.md'], desc='Delivery cluster delivers malware payload')
for k in ['file-weifile-cur','file-frame','file-rce-loader','file-rce-module','file-worker-184','file-worker-186','file-worker-187','file-mod-186','file-mod-187','file-peworker-cur','file-sbx0','file-sbx1','file-index-lt18','file-minjs']:
    rel('hosts', 'cluster-delivery', 'file:'+k, 'A2', evidence=['3/evidence/derived/payload-analysis.md'], desc='Chain file hosted by delivery cluster')
for k in ['file-weifile-cur','file-frame','file-rce-loader','file-rce-module','file-worker-184','file-worker-186','file-worker-187','file-mod-186','file-mod-187','file-peworker-cur','file-sbx0','file-sbx1','file-index-lt18','file-minjs']:
    rel('hosts', 'del-tf', 'file:'+k, 'A1', evidence=['3/evidence/derived/payload-analysis.md'], desc='tf serves chain file')
    rel('hosts', 'del-ttfs', 'file:'+k, 'A1', evidence=['3/evidence/derived/payload-analysis.md'], desc='ttfs serves identical chain file')
for h in ['del-tf','del-ttfs','cluster-delivery']:
    for m in ['mal:mal-darksword-chain','mal:mal-pe-worker','mal:mal-coruna-style']:
        rel('delivers', h, m, 'A1', evidence=['3/evidence/derived/payload-analysis.md'], desc=f'{h} delivers {m}')
for l in ['gepvh','99vv89','99vv82','qyul30','99jj16','qyl0016','99re','zgg77','cluster-lure']:
    rel('delivers', l, 'mal:mal-darksword-chain', 'A2', evidence=['0/49646-video.html','3/evidence/derived/http-lure.md'], desc=f'{l} hidden iframe loads DarkSword chain')
    rel('delivers', l, 'mal:mal-coruna-style', 'A2', evidence=['3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md'], desc=f'{l} hidden iframe -> weifile routes iOS<18 to Coruna-style package')
for ukey, h in [('url-tf-weifile','del-tf'),('url-tf-frame','del-tf'),('url-tf-loader','del-tf'),('url-tf-peworker','del-tf'),('url-tf-index-lt18','del-tf'),('url-tf-minjs','del-tf'),('url-ttfs-weifile','del-ttfs'),('url-ttfs-frame','del-ttfs'),('url-ttfs-peworker','del-ttfs'),('url-ttfs-index-lt18','del-ttfs'),('url-c2-beacon','c2-domains'),('url-c2-result','c2-domains'),('url-c2-kbd','c2-domains'),('url-admin-login','c2-admin'),('url-tsdd-config-hsykfz','be-hsykfz-sha'),('url-tsdd-config-shebvb','be-shebvb-sha')]:
    if ('url:'+ukey) in KEY2ID:
        rel('hosts', h, 'url:'+ukey, 'A1' if h in ('del-tf','del-ttfs','c2-domains','c2-admin') else 'B2', evidence=['3/evidence/derived/http-lure.md','3/evidence/derived/lead-notes.md'], desc=f'{h} hosts URL {ukey}')

# 10.8 related-to (mirror/redundancy/ownership/network)
rel('related-to', 'del-tf', 'del-ttfs', 'A1', evidence=['3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md'], desc='Parallel redundant delivery hosts serving byte-identical content/ETags/Last-Modified from common origin; ttfs replaced tf as default for 7/8 landings while tf retained for gepvh')
rel('related-to', 'c2-54', 'c2-ip', 'B2', evidence=['README.md','2/ANALYSIS.md'], desc='Historical C2 IP 54.254.139.54 -> current 3.0.239.81 (README baseline)')
for a,b in [('be-hsykfz-main','be-hsykfz-sha'),('be-shebvb-main','be-shebvb-sha'),('be-hsykfz-main','be-shebvb-main'),('be-hsykfz-sha','be-shebvb-sha')]:
    rel('related-to', a, b, 'B2', evidence=['3/evidence/opsec/ports-services/','3/evidence/derived/http-c2-backend.md'], desc='Paired/parallel backend host with same service mix/panel build (GVA or TSDD+MinIO+MySQL)')
for sh in ['shell-dzhkfz','shell-hsykfz','shell-shebvb']:
    rel('related-to', 'email:477454251@qq.com', sh, 'B3', evidence=['2/whois-2026-12-24.txt'], desc='Shared registrant contact email across shell companies; shared agency contact, not unique person ID')
    rel('related-to', 'user:477454251@qq.com', sh, 'C3', evidence=['2/whois-2026-12-24.txt'], desc='Registration-contact identity; do not treat as verified human operator')
for a,b in [('99vv89','99vv82'),('99vv89','99jj16'),('99vv89','99re'),('99vv82','99jj16'),('99vv82','99re'),('99jj16','99re')]:
    rel('related-to', a, b, 'A2', evidence=['3/evidence/derived/http-lure.md'], desc='Same 久久热 adult-network template/favicon/cnzz/ad domains — NOT an O.E.KI attribution bridge; included separately only because each directly embeds O.E.KI iframe')
rel('related-to', 'qyul30', 'qyl0016', 'A2', evidence=['3/evidence/derived/http-lure.md'], desc='Same 青娱乐 template/favicon/51.la ID — NOT an O.E.KI attribution bridge; each directly embeds O.E.KI iframe')
rel('related-to', 'gepvh', 'cluster-lure', 'A2', evidence=['3/evidence/derived/http-lure.md'], desc='gepvh.com is a separate purpose-built Telegram lure; no shared favicon/analytics with the seven adult/gambling pages; only common link is O.E.KI iframe/chain')

# 10.9 attack-pattern tagging on infrastructure (related-to)
for c in M.CLUSTERS + M.NODES:
    key = c['key']
    for tid in ATTACK_MAP.get(key, []):
        rel('related-to', key, 'attp:'+tid, 'B2', evidence=c.get('evidence',[])[:3], desc=f'ATT&CK technique {tid} applies to this infrastructure node/cluster (source/preparation/delivery tagging)', tlp='green')

# 10.10 indicates: indicator -> target
for d in IND_DEFS:
    tgt = d['target']
    if tgt in ('mal:mal-pe-worker','mal:mal-darksword-chain','mal:mal-coruna-style'):
        pass
    elif tgt not in KEY2ID:
        print('WARN indicator target not in KEY2ID', d['key'], tgt)
        continue
    code = d.get('admiralty','A2')
    rel('indicates', 'ind:'+d['key'], tgt, code, evidence=['3/evidence/derived/lead-notes.md','3/evidence/derived/http-lure.md','3/evidence/derived/payload-analysis.md','3/evidence/derived/dns-observations-2026-12-25.json'], desc=f"Indicator {d['key']} ({d['category']}) indicates {tgt}: {d.get('note','')}", tlp='amber' if d['category']=='blocklist' else 'amber')

print('relationships:', len([o for o in ALL.values() if o.get('type')=='relationship']), 'objects:', len(ALL))
# ---------------------------------------------------------------------------
# 11. Report SDO + bundle assembly + validation + provenance outputs
# ---------------------------------------------------------------------------
REPORT_ID = sid('report', 'oeki-2026-12-25')
content_ids = [oid for oid in ORDER if ALL[oid].get('type') not in ('marking-definition','extension-definition','identity','report')]
rep = v21.Report(
    id=REPORT_ID, name='O.E.KI / 0/49646-video.html active reconnaissance and infrastructure analysis (2026-12-25)',
    description='STIX 2.1 report for the O.E.KI attack chain anchored at 0/49646-video.html. Active recon 2026-12-25 UTC; TLP:AMBER; excludes J.I.N2, hsylc888.com, adjacent same-kit deployments and the broader adult/gambling mirror network (see unattributed-candidates bundle).',
    report_types=['threat-report'], published=NOW, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
    object_refs=content_ids, object_marking_refs=tlp_refs('amber'), allow_custom=True,
    x_report_files=['3/REPORT.md','3/ACTOR-PATTERNS-AND-PREDICTIONS.md','3/stix/README.md','3/iocs.csv','3/provenance.csv','3/evidence-grades.csv'],
    x_tlp='TLP:AMBER', x_scope='attributed O.E.KI campaign infrastructure only',
    external_references=[{'source_name':'oeki-recon-2026-12-25','description':'Active recon collection window 2026-12-25 15:36-16:15 UTC; repository baseline 2026-10-29/30, refresh 2026-12-24 05:45 UTC'}],
    x_provenance=prov_block(['README.md','2/ANALYSIS.md','3/evidence/derived/lead-notes.md','3/evidence/derived/http-lure.md','3/evidence/derived/http-c2-backend.md','3/evidence/derived/payload-analysis.md','3/evidence/derived/dns-whois.md','3/evidence/derived/ct-osint.md'], 'synthesis of repository + active recon'),
)
add(rep)

# evolution schema
schema = {
    '$schema': 'http://json-schema.org/draft-07/schema#',
    '$id': 'https://example.org/oeki/stix/infrastructure-evolution-1.0.schema.json',
    'title': 'O.E.KI Infrastructure Evolution Extension (property-extension)',
    'description': 'Extension properties attached to STIX 2.1 infrastructure objects to carry churn/migration semantics.',
    'type': 'object',
    'properties': {
        'extension_type': {'const': 'property-extension'},
        'churn_role': {'type': 'string', 'enum': ['added','replaced','reused','retired']},
        'predecessor_ref': {'type': ['string','null'], 'pattern': '^infrastructure--'},
        'successor_ref': {'type': ['string','null'], 'pattern': '^infrastructure--'},
        'retired_reason': {'type': ['string','null'], 'enum': ['exposed','proactive_rotation','cost','law_enforcement_takedown','unknown',None]},
        'active_window': {'type': 'object', 'properties': {'first_seen': {'type':'string'}, 'last_seen': {'type':'string'}, 'observation_window': {'type':'object'}, 'status': {'type':'string'}}, 'required': ['first_seen','last_seen','status']},
        'reuse_of_fingerprint': {'type': 'array', 'items': {'type': 'object', 'properties': {'type': {'type':'string'}, 'value': {'type':'string'}}, 'required': ['type','value']}},
    },
    'required': ['extension_type','churn_role','predecessor_ref','successor_ref','retired_reason','active_window','reuse_of_fingerprint'],
    'additionalProperties': False,
}
(OUT_DIR/'oeki-infrastructure-evolution.schema.json').write_text(json.dumps(schema, indent=1))

# Bundle
bundle_id = 'bundle--' + str(uuid.uuid5(NS, 'bundle-main-2026-12-25'))
bundle = {'type': 'bundle', 'id': bundle_id, 'objects': [ALL[oid] for oid in ORDER]}
bundle_path = OUT_DIR / 'oeki-infrastructure-bundle-2026-12-25.json'
bundle_path.write_text(json.dumps(bundle, indent=1, ensure_ascii=False))

# ---------------------------------------------------------------------------
# 12. Validation
# ---------------------------------------------------------------------------
validation = {'generated_utc': M.BASE_TIME, 'bundle': str(bundle_path.relative_to(ROOT)), 'checks': [], 'errors': [], 'warnings': []}
def check(name, ok, detail=''):
    validation['checks'].append({'name': name, 'ok': bool(ok), 'detail': detail})
    if not ok: validation['errors'].append(f'{name}: {detail}')

ids = [o['id'] for o in bundle['objects']]
check('unique_ids', len(ids) == len(set(ids)), f'{len(ids)} objects, {len(set(ids))} unique')
check('bundle_has_objects', len(ids) > 100, f'{len(ids)} objects')
# id/type consistency
bad = [oid for oid in ids if oid.split('--')[0] != ALL[oid]['type']]
check('id_type_prefix_consistent', not bad, str(bad[:5]))
# type counts
from collections import Counter
tc = Counter(o['type'] for o in bundle['objects'])
validation['type_counts'] = dict(tc)
# marking refs resolve
mark_ids = set(M.TLP.values())
missing_mark = []
for o in bundle['objects']:
    for r in o.get('object_marking_refs', []):
        if r not in mark_ids: missing_mark.append((o['id'], r))
check('all_marking_refs_resolve', not missing_mark, str(missing_mark[:5]))
# TLP on content objects
content_types = {'infrastructure','domain-name','ipv4-addr','ipv6-addr','url','x509-certificate','file','autonomous-system','email-addr','user-account','malware','threat-actor','intrusion-set','campaign','attack-pattern','indicator','relationship','report','identity'}
no_tlp = [o['id'] for o in bundle['objects'] if o['type'] in content_types and not o.get('object_marking_refs')]
check('tlp_assigned_to_content_objects', not no_tlp, str(no_tlp[:5]))
# SRO refs resolve
all_ids = set(ids)
bad_refs = []
for o in bundle['objects']:
    if o['type'] == 'relationship':
        for k in ('source_ref','target_ref'):
            if o[k] not in all_ids: bad_refs.append((o['id'], k, o[k]))
    if o['type'] == 'report':
        for r in o.get('object_refs', []):
            if r not in all_ids: bad_refs.append((o['id'], 'object_refs', r))
check('all_sro_and_report_refs_resolve', not bad_refs, str(bad_refs[:5]))
# infrastructure required fields
infra_required = ['name','infrastructure_types','first_seen','last_seen','kill_chain_phases','confidence','spec_version']
infra_bad = []
for o in bundle['objects']:
    if o['type'] == 'infrastructure':
        for f in infra_required:
            if o.get(f) in (None, [], ''): infra_bad.append((o['id'], f))
        if EXT_ID not in o.get('extensions', {}): infra_bad.append((o['id'], 'evolution_extension'))
check('infrastructure_required_fields', not infra_bad, str(infra_bad[:8]))
# extension schema validation
ext_obj = next(o for o in bundle['objects'] if o['id'] == EXT_ID)
ev_bad = []
for o in bundle['objects']:
    if o['type'] == 'infrastructure':
        ex = o.get('extensions', {}).get(EXT_ID, {})
        try:
            jsonschema.validate(ex, schema)
        except Exception as e:
            ev_bad.append((o['id'], str(e).splitlines()[0][:120]))
check('evolution_extension_schema', not ev_bad, str(ev_bad[:8]))
# indicator patterns
pat_bad = []
for o in bundle['objects']:
    if o['type'] == 'indicator':
        try:
            res = run_validator(o['pattern'])
            if res: pat_bad.append((o['id'], res))
        except Exception as e:
            pat_bad.append((o['id'], str(e)[:120]))
check('indicator_patterns_valid', not pat_bad, str(pat_bad[:8]))
# per-object stix2 parse (skip TLP 2.0 marking definitions; library 3.0.1 supports TLP 1.0 only)
parse_bad = []
for o in bundle['objects']:
    if o['type'] == 'marking-definition': continue
    try:
        stix2.parse(o, allow_custom=True)
    except Exception as e:
        parse_bad.append((o['id'], o['type'], str(e)[:120]))
check('stix2_parse_non_marking_objects', not parse_bad, str(parse_bad[:6]))
if parse_bad: validation['warnings'].append(f'stix2 parse failures: {len(parse_bad)} (see parse_bad)')
validation['parse_bad'] = parse_bad[:20]
# TLP 2.0 marking objects shape
tlp_bad = []
for o in bundle['objects']:
    if o['type'] == 'marking-definition':
        if TLP_EXT_ID not in o.get('extensions', {}) or o['extensions'][TLP_EXT_ID].get('tlp_2_0') not in ('clear','green','amber','amber+strict','red'):
            tlp_bad.append(o['id'])
check('tlp_2_0_marking_shape', not tlp_bad, str(tlp_bad))
# indicator blocklist/watchlist counts
ind_counts = Counter(o.get('x_blocklist_category') for o in bundle['objects'] if o['type']=='indicator')
validation['indicator_categories'] = dict(ind_counts)
infra_status = Counter((o.get('x_status'), o.get('extensions',{}).get(EXT_ID,{}).get('churn_role')) for o in bundle['objects'] if o['type']=='infrastructure')
validation['infrastructure_status_churn'] = {str(k): v for k,v in infra_status.items()}
validation['counts'] = {'objects': len(ids), 'infrastructure': tc.get('infrastructure',0), 'relationships': tc.get('relationship',0), 'indicators': tc.get('indicator',0), 'x509': tc.get('x509-certificate',0), 'files': tc.get('file',0), 'domains': tc.get('domain-name',0), 'ips': tc.get('ipv4-addr',0)+tc.get('ipv6-addr',0), 'asns': tc.get('autonomous-system',0)}
validation['ok'] = all(c['ok'] for c in validation['checks'])
(OUT_DIR/'validation-report.json').write_text(json.dumps(validation, indent=1))

# ---------------------------------------------------------------------------
# 13. Provenance and evidence-grade CSVs
# ---------------------------------------------------------------------------
# add generic provenance rows for domains/IPs/URLs/ASNs if not already present
for dkey,(val,node_key,role,fs,ls,cat) in M.DOMAINS.items():
    oid = KEY2ID['domain:'+dkey]
    for fld,valx in [('value',val),('x_first_seen',fs),('x_last_seen',ls),('x_blocklist_category',cat)]:
        PROV_ROWS.append(dict(object_id=oid,object_type='domain-name',field=fld,value=valx,source='DoH/dig + WHOIS/CT + repo',method='DNS + WHOIS/CT + active GET',collected_at=M.BASE_TIME,evidence='3/evidence/derived/dns-observations-2026-12-25.json',evidence_grade='direct_observation' if fld!='x_blocklist_category' else 'multi_source_agreement',admiralty='A1' if fld!='x_blocklist_category' else 'B2',confidence=100 if fld!='x_blocklist_category' else 83))
for key,(val,node_key,role,fs,ls,cat,asn,asn_name,hosting) in list(M.IPS.items()) + list(M.EXTRA_IPS.items()):
    oid = KEY2ID['ip:'+key]
    for fld,valx in [('value',val),('x_asn',asn),('x_hosting',hosting),('x_first_seen',fs),('x_last_seen',ls),('x_blocklist_category',cat)]:
        PROV_ROWS.append(dict(object_id=oid,object_type='ipv4-addr',field=fld,value=valx,source='DNS/PTR + Team Cymru/ipinfo/InternetDB + nmap',method='DNS + passive IP intel + limited port/service probe',collected_at=M.BASE_TIME,evidence='3/evidence/osint/ip-asn/ip-asn-observations-2026-12-25.json; 3/evidence/ports/',evidence_grade='direct_observation' if fld in ('value','x_first_seen','x_last_seen') else 'multi_source_agreement',admiralty='A1' if fld in ('value','x_first_seen','x_last_seen') else 'A2',confidence=100 if fld in ('value','x_first_seen','x_last_seen') else 92))
for key,(val,node_key,role,fs,ls,cat) in list(M.URLS.items()) + list(EXTRA_URLS.items()):
    oid = KEY2ID['url:'+key]
    for fld,valx in [('value',val),('x_role',role),('x_blocklist_category',cat)]:
        PROV_ROWS.append(dict(object_id=oid,object_type='url',field=fld,value=valx,source='direct HTTP GET/HEAD + static payload analysis',method='HTTP(S) GET + static analysis',collected_at=M.BASE_TIME,evidence='3/evidence/derived/http-lure.md; 3/evidence/derived/payload-analysis.md',evidence_grade='direct_observation',admiralty='A1',confidence=100))

with open(ROOT/'3'/'provenance.csv','w',newline='') as f:
    w = csv.DictWriter(f, fieldnames=['object_id','object_type','field','value','source','method','collected_at','evidence','evidence_grade','admiralty','confidence'])
    w.writeheader()
    for row in PROV_ROWS: w.writerow(row)

grade_rows = []
for o in bundle['objects']:
    if o['type'] in ('infrastructure','malware','threat-actor','intrusion-set','campaign','indicator','relationship','attack-pattern','x509-certificate','file'):
        grade_rows.append(dict(object_id=o['id'], object_type=o['type'], name=o.get('name') or o.get('value') or o.get('relationship_type') or '', evidence_grade=o.get('x_evidence_grade',''), admiralty=o.get('x_admiralty',''), confidence=o.get('confidence', o.get('x_confidence','')), tlp=o.get('object_marking_refs',[None])[0], scope=o.get('x_blocklist_category','') or o.get('x_status','')))
with open(ROOT/'3'/'evidence-grades.csv','w',newline='') as f:
    w = csv.DictWriter(f, fieldnames=['object_id','object_type','name','evidence_grade','admiralty','confidence','tlp','scope'])
    w.writeheader()
    for row in grade_rows: w.writerow(row)

# IOC CSV (blocklist/watchlist) linked to indicator+target IDs
with open(ROOT/'3'/'iocs.csv','w',newline='') as f:
    w = csv.writer(f)
    w.writerow(['category','indicator_id','indicator_type','value_or_pattern','target_infrastructure_ref','target_name','first_seen','last_seen','confidence','admiralty','evidence_grade','note'])
    for d in IND_DEFS:
        tgt = d['target']
        tname = ALL.get(KEY2ID.get(tgt,''),{}).get('name', tgt)
        w.writerow([d['category'], sid('indicator',d['key']), d['ioc'], d['pattern'], KEY2ID.get(tgt, ATTACK2ID.get(tgt,'')), tname, d.get('first_seen',''), M.RECON_END, conf(d.get('admiralty','A2')), d.get('admiralty','A2'), grade(d.get('admiralty','A2')), d.get('note','')])

# metrics / counts summary for report
summary = {
    'generated_utc': M.BASE_TIME,
    'bundle': str(bundle_path.relative_to(ROOT)),
    'bundle_id': bundle_id,
    'counts': validation['counts'],
    'type_counts': validation['type_counts'],
    'indicator_categories': validation['indicator_categories'],
    'infrastructure_status_churn': validation['infrastructure_status_churn'],
    'validation_ok': validation['ok'],
    'errors': validation['errors'],
    'warnings': validation['warnings'],
}
(OUT_DIR/'bundle-summary.json').write_text(json.dumps(summary, indent=1))
print(json.dumps(summary, indent=1))
print('DONE')
# end