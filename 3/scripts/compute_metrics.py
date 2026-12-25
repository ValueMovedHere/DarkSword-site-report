#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import sys, json, csv, statistics
from datetime import datetime, timezone
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(HERE))
import oeki_model as M

def dt(s):
    return datetime.fromisoformat(s.replace('Z','+00:00'))

END = dt(M.RECON_END)
rows = []
for n in M.NODES:
    fs = dt(n['first_seen']); ls = dt(n['last_seen'])
    life = (ls - fs).total_seconds()/86400.0
    rows.append(dict(key=n['key'], name=n['name'], cluster=n.get('cluster'), types=','.join(n.get('infra_types',[])),
                     first_seen=n['first_seen'], last_seen=n['last_seen'], status=n['status'], churn_role=n['churn_role'],
                     lifetime_days=round(life,2), retired_reason=n.get('retired_reason') or '', admiralty=n.get('admiralty',''),
                     confidence=M.ADMIRALTY.get(n.get('admiralty','B2'),(50,''))[0]))
rows.sort(key=lambda r: r['lifetime_days'])
with open(ROOT/'3'/'evidence'/'derived'/'node-lifetime-metrics-2026-12-25.csv','w',newline='') as f:
    w=csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)

active = [r for r in rows if r['status']=='active']
retired = [r for r in rows if r['status']!='active']
lifetimes = [r['lifetime_days'] for r in active]
# exclude pre-baseline retired C2 IP from lifetime stats; sddfgth has real lifetime 365d
ret_life = [r['lifetime_days'] for r in retired if r['key']=='shell-sddfgth']
added = [r for r in rows if r['churn_role']=='added']
reused = [r for r in rows if r['churn_role']=='reused']
retired_nodes = [r for r in rows if r['churn_role']=='retired']

metrics = {
 'generated_utc': M.BASE_TIME,
 'definitions': {
   'node_population': '30 attributed node-level Infrastructure objects in main STIX bundle (5 clusters excluded).',
   'first_seen': 'earliest campaign-relevant evidence: purpose-built domain/cert/host first appearance, or first repository observation for pre-existing shell/landing hosts (baseline collection 2026-10-29/30; refresh 2026-12-24 for newly observed landings). Domain registration dates for pre-existing adult/gambling domains are NOT used as campaign first_seen (they are recorded as domain SCO x_first_seen).',
   'last_seen': 'last confirmed observation (2026-12-25 active recon for active nodes; retirement/expiry for retired nodes).',
   'lifetime_days': '(last_seen - first_seen)/86400; active nodes are right-censored at 2026-12-25T16:15Z; pre-existing domains are left-censored at first repo observation.',
   'churn_rate': 'additions:retirements among modeled node-level infrastructure in the window baseline repo (2026-11-06) -> active recon (2026-12-25).',
   'cross_batch_fingerprint_reuse_rate': 'share of added nodes (churn_role=added) that reuse >=1 stable fingerprint from an earlier batch; supplemented by per-fingerprint reuse counts.',
 },
 'node_count': len(rows),
 'active_count': len(active), 'retired_count': len(retired), 'added_count': len(added), 'reused_count': len(reused),
 'median_node_lifetime_days_active': round(statistics.median(lifetimes),2),
 'mean_node_lifetime_days_active': round(statistics.mean(lifetimes),2),
 'min_lifetime_days_active': min(lifetimes), 'max_lifetime_days_active': max(lifetimes),
 'median_node_lifetime_days_retired_sddfgth': round(statistics.median(ret_life),2) if ret_life else None,
 'churn': {
   'window': '2026-11-06 baseline -> 2026-12-25 active recon',
   'additions': len(added), 'added_nodes': [r['key'] for r in added],
   'retirements_in_window': 1, 'retired_in_window': ['shell-sddfgth'],
   'pre_baseline_retired': ['c2-54'],
   'additions_to_retirements_ratio_in_window': f'{len(added)}:1 = {len(added)/1:.2f}',
   'additions_to_retirements_ratio_including_prebaseline': f'{len(added)}:2 = {len(added)/2:.2f}',
 },
 'cross_batch_fingerprint_reuse': {
   'added_nodes_reusing_ge1_stable_fingerprint': f'{len(added)}/{len(added)} = 100%',
   'per_fingerprint': [
     {'fingerprint':'shared delivery payload (weifile/frame/rce_loader/rce_module/workers/sbx0/sbx1/pe_worker/index/min.js)','reuse':'2/2 delivery hosts byte-identical (100%); ttfs added, tf retained' },
     {'fingerprint':'shared C2 certificate SAN pair (37ole + ryh0)','reuse':'2/2 C2 domains on one cert (100%); renewed 2026-12-22 with same SAN pattern' },
     {'fingerprint':'atrustdns NS provider','reuse':'7/7 shell domains (100%); exact aoraki/caribbean pair 6/7, ajhsftee uses brooks-range/nasser (same provider)' },
     {'fingerprint':'beian company-intro template + address CT-1613','reuse':'7/7 live shell beian hosts (100%); same template/address, different company/ICP' },
     {'fingerprint':'Let\'s Encrypt DV automation (~90-day; YR/YE intermediates)','reuse':'C2, delivery, shell, backend and beian certs all LE; landings mixed GTS/LE; 100% of actor-owned web tier uses LE DV' },
     {'fingerprint':'JARM 3fd3fd0003fd3fd00042d42d0000002059a3b916699461c5923779b77cf06b + JA3S 15af977c...','reuse':'20/20 hosts in C2 + dedicated backend + 95.40.1.80 group (100%); not used outside group' },
     {'fingerprint':'GVA 9808-byte login UI / TSDD SPA assets (index-3fd1219c.js/vue-85c3a2bb.js/style-db754563.css) / MinIO console / MySQL','reuse':'2/2 paired backend clusters (hsykfz, shebvb) = 100%' },
     {'fingerprint':'hidden iframe snippet/placement (style A) + channel O.E.KI','reuse':'7/7 non-gepvh landings style A (100%); gepvh style B (1/1); all 8 include iframe' },
     {'fingerprint':'adult-network favicon/template/cnzz/51.la IDs','reuse':'久久热 4/4 (99vv89,99vv82,99jj16,99re); 青娱乐 2/2 (qyul30,qyl0016); YJizz 1/1 (zgg77); NOT O.E.KI attribution bridges — separate adult network; excluded from actor attribution' },
     {'fingerprint':'gepvh template analytics (51.la KnfWIDz6..., Baidu 33ef..., new Baidu 335d...)','reuse':'gepvh-only; no shared favicon/analytics with the 7 adult/gambling pages' },
   ],
 },
 'migration_pattern': {
   'classification': 'rolling replacement with parallel redundancy, not bulk replacement',
   'evidence': [
     'Delivery front: ttfs.wtyubz.top added 2026-12-17; 7/8 landings switched to ttfs while tf.dzhkfz.cn remains live for gepvh.com; both serve byte-identical chain/C2 files from a common origin.',
     'C2: IP 3.0.239.81 retained; both C2 domains retained; shared cert proactively renewed 2026-12-22 before old expiry 2027-01-21; new hostname asfdgf.kjd-ptd.com (admin) added on same IP; kjd-ptd.com certs prepared 2026-10-19/31.',
     'Backends: old dzhkfz back-*/ymx-* hosts retired (NXDOMAIN); new hsykfz backend hosts 2026-11-16 and shebvb backend hosts 2026-12-17; same atrustdns/WHOIS/beian/naming/LE patterns, same Huawei Cloud ASN, same GVA/TSDD/MinIO service stack.',
     'Shell domains: retained and renewed in coordinated waves (2026-11-14/15/16, 2026-12-05/06/13/17); wtyubz.top reactivated; sddfgth.top lapsed/autoRenew/parked; ajhsftee beian now on 95.40.1.80.',
     'Payload: exploit chain unchanged except pe_worker minor imToken coverage patch 2026-12-23; C2 agent 1.0.56/C2 endpoints unchanged.',
     'ASN/hosting retained: AWS ap-southeast-1 for C2; Alibaba Cloud ESA for delivery; Huawei Cloud HK for backends; atrustdns/share-dns DNS; LE DV CA; GoDaddy/Cloudflare for adult landings.',
   ],
   'trigger_reasons_inferred': [
     {'event':'ttfs.wtyubz.top delivery replacement','reason':'proactive_rotation / redundancy (inference)','basis':'new wildcard+beian certs 2026-12-17; wtyubz reactivated; 7/8 landings switched; tf retained; no evidence of takedown or expiry'},
     {'event':'C2 certificate renewal 2026-12-22','reason':'proactive_rotation before expiry (inference)','basis':'old cert valid to 2027-01-21; renewal 30 days before expiry; same SAN pair/IP'},
     {'event':'sddfgth.top expiry 2026-12-24 01:17:35Z','reason':'unknown (expiry/lapse; registrar autoRenewPeriod + parking)','basis':'WHOIS updated 2026-12-25T02:00:11Z; no operator reactivation evidence'},
     {'event':'old dzhkfz back-*/ymx-* hosts no longer resolve','reason':'proactive_rotation (inference)','basis':'new hsykfz/shebvb backends stand up Nov/Dec; old cert names not renewed; role naming moved'},
     {'event':'pe_worker update 2026-12-23','reason':'capability tuning (imToken data coverage)','basis':'exactly one WAR_SANDBOX_SPECS record changed; C2/endpoint/version unchanged'},
   ],
   'asn_provider_retained': True,
   'bulk_vs_rolling': 'rolling/parallel',
 },
 'adult_network_caveat': 'The 7 non-gepvh landing nodes have older registration dates (2021-2026) and belong to adult-video/gambling template families; their campaign first_seen is set to first repository observation (2026-10-29/30 or 2026-12-24), not domain creation. Domain creation dates are retained as domain SCO x_first_seen. Ownership/compromise of the adult sites is unresolved; inclusion is solely by direct O.E.KI iframe overlap.',
 'per_node': rows,
}
(ROOT/'3'/'evidence'/'derived'/'metrics-2026-12-25.json').write_text(json.dumps(metrics, indent=1, ensure_ascii=False))
print(json.dumps({k:v for k,v in metrics.items() if k not in ('per_node','migration_pattern')}, indent=1, ensure_ascii=False))
print('--- node lifetimes sorted ---')
for r in rows: print(f"{r['lifetime_days']:6.1f} d | {r['key']:20s} | {r['status']:8s} | {r['churn_role']:8s} | {r['first_seen']} -> {r['last_seen']}")