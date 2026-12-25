#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build the separate STIX 2.1 bundle for unattributed candidates / exclusion reasons (2026-12-25)."""
import json, uuid
from pathlib import Path
import stix2
from stix2 import v21

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
OUT_DIR = ROOT / '3' / 'stix'
NOW = '2026-12-25T16:15:00.000Z'
NS = uuid.uuid5(uuid.NAMESPACE_URL, 'https://example.org/oeki/darksword-2026-12-25-candidates')
def sid(typ, key): return f"{typ}--{uuid.uuid5(NS, typ + ':' + str(key))}"
TLP = {'clear':'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487','green':'marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb','amber':'marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421','amber+strict':'marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003','red':'marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1'}
TLP_NAMES = {'clear':'TLP:CLEAR','green':'TLP:GREEN','amber':'TLP:AMBER','amber+strict':'TLP:AMBER+STRICT','red':'TLP:RED'}
TLP_EXT_ID = 'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d'
IDENT_ID = sid('identity','oeki-recon-candidates')
ALL = {}; ORDER = []
def add(obj):
    d = json.loads(obj.serialize()) if not isinstance(obj, dict) else obj
    if d['id'] in ALL: return d['id']
    ALL[d['id']] = d; ORDER.append(d['id']); return d['id']

for lvl, mid in TLP.items():
    add({'type':'marking-definition','spec_version':'2.1','id':mid,'created':'2022-10-01T00:00:00.000Z','name':TLP_NAMES[lvl],'extensions':{TLP_EXT_ID:{'extension_type':'property-extension','tlp_2_0':lvl}}})
add({'type':'extension-definition','spec_version':'2.1','id':TLP_EXT_ID,'created':'2022-10-01T00:00:00.000Z','modified':'2022-10-01T00:00:00.000Z','created_by_ref':IDENT_ID,'name':'TLP 2.0 Marking Definition Extension','description':'Official OASIS TLP 2.0 marking extension.','schema':'https://raw.githubusercontent.com/oasis-open/cti-stix-common-objects/main/extension-definition-specifications/tlp-2.0/extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d.json','version':'1.0.0','extension_types':['property-extension'],'extension_properties':['tlp_2_0'],'object_marking_refs':[TLP['clear']]})
add(v21.Identity(id=IDENT_ID,name='DarkSword Site Report — Recon Team (candidates)',description='Unattributed candidates and exclusion reasons; separate from the attributed O.E.KI bundle.',identity_class='organization',created=NOW,modified=NOW,object_marking_refs=[TLP['clear']],allow_custom=True))

# Candidate definitions: key, name, types, aliases, first_seen, last_seen, status, score, priority, classification, exclusion_reason, link_test, evidence
CANDIDATES = [
 ('cand-jin2','J.I.N2 cluster (jx9adrpc5z8094di7.net / kfsdljlows.com) — separate deployment',['command-and-control','phishing','staging'],['jx9adrpc5z8094di7.net','kfsdljlows.com','www.jx9adrpc5z8094di7.net','unlockbrieff.com','coinexbig.com','kklinkedin.com','claim-eth.test6688.net','www.linkedin5.com','ov.mncs01.com','sfdflkjjsklfjskdf.icu'],'2026-09-11T19:00:54Z','2026-12-25T16:00:00Z','active','high','Separate J.I.N2 cluster with own delivery host, chain/C2 kfsdljlows.com, older pe_worker (789,245 B; 0175ff21...) and channels J.I.N2, B.A.IL, H.E.I8, J.U.N5, X.H.X2, D.I.TE, L.V.22; no shared cert/IP/NS-pair/channel/C2/payload/analytics with O.E.KI.',['3/evidence/derived/unattributed-candidates-2026-12-25.md','2/ANALYSIS.md','3/evidence/derived/ct-osint.md']),
 ('cand-trxusdtvip','trxusdtvip.com/.vip cluster (channel 8.X.6Q; C2 trxusdtvip.vip)',['command-and-control','phishing','staging'],['trxusdtvip.com','trxusdtvip.vip','8.216.40.189'],'2026-12-21T00:00:00Z','2026-12-25T16:00:00Z','active','medium','Separate active DarkSword deployment with own C2 trxusdtvip.vip, own pe_worker (879,862 B; 428f2d63...) and channel 8.X.6Q. Weak/moderate ecosystem overlap only: Gname registrar, share-dns NS provider (A5/B5 vs A11/A12/A6), same kit/protocol/hidden-iframe style. Do not merge; follow up as possible related operator/reseller.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md','3/evidence/derived/dns-whois.md']),
 ('cand-cbo38','cbo38.org cluster (channel U.G.PX; C2 cbo38.org)',['command-and-control','phishing','staging'],['cbo38.org','xso55088.org','xso55089.org','4k57.org','65tao.org','cc73.org','cd9emg.org','hakk75.org','hlwi17.com'],'2026-12-01T00:00:00Z','2026-12-25T16:00:00Z','active','medium','Separate DarkSword deployment with own C2 cbo38.org, own pe_worker (879,802 B; 28e4cfdc...) and channel U.G.PX; no shared cert/IP/NS-pair/channel/C2/payload with O.E.KI; kit/route.js/statistic family only.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-ayxpg','ayxpg.com / admin.ayxpg.com / 207.2.122.86 — GhostWave 26.x lab + DarkSword admin backend',['command-and-control','phishing','staging'],['ayxpg.com','admin.ayxpg.com','im.ayxpg.com','meeting.ayxpg.com','207.2.122.86'],'2026-11-23T16:15:30Z','2026-12-25T16:00:00Z','active','high','New active lab/console: fresh LE+Sectigo certs and WHOIS update on 2026-12-25; admin.ayxpg.com serves decoy activity page + exploit harness; rce_loader.js 46,436 B (5e42091d...) implements Coruna/DarkSword/GhostWave 26.x routing; URLScan metadata records https://207.2.122.86:8443/ title DarkSword 管理后台 (not connected). No shared cert/IP/NS-pair/channel/C2/O.E.KI strings; separate GhostWave/DarkSword experiment. High-priority separate node.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md','3/evidence/derived/dns-whois.md']),
 ('cand-i9top','i9top.com / xingxingyouxi.com / songsongwang.com cluster (7 new certs, 15 hostnames)',['phishing','staging'],['i9top.com','www.i9top.com','vmt.i9top.com','qfz.i9top.com','hgp.i9top.com','brk.i9top.com','ndswj.i9top.com','xingxingyouxi.com','songsongwang.com'],'2026-12-24T08:40:29Z','2026-12-25T16:00:00Z','active','medium','New same-kit-adjacent lure/router cluster issuing 7 certs in ~20h; Cloudflare NS curt/colette; URLScan matched weifile.html/filename; /prlmezza/ now 403/404; no O.E.KI strings/hosts/certs; chain content unverified. Excluded; monitor.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-trx1lol','trx1.lol / meetyou.lol / trx3.lol — iOS 26-capable DarkSword loader',['staging','command-and-control'],['trx1.lol','trx3.lol','meetyou.lol','38.55.252.131'],'2026-12-21T00:00:00Z','2026-12-25T16:00:00Z','active','medium','Registered 2026-12-21; iCloud lure + /assets/rce_loader.js (35,562 B) supporting rce_worker_26.js/rce_module_26.js; own cert SAN/IP 38.55.252.131 (Cloudvalley MY); no weifile/O.E.KI strings; separate active iOS 26-capable deployment.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-globalso','Globalso / Z.M.LI cluster (scriptcachehub.com, cloudfff.com, typescripthub.com)',['phishing','staging'],['qd.scriptcachehub.com','scriptcachehub.com','adm.scriptcachehub.com','aj.scriptcachehub.com','qd.cloudfff.com','cloudfff.com','aj.cloudfff.com','qd.typescripthub.com','typescripthub.com','adm.typescripthub.com'],'2026-10-19T00:00:00Z','2026-12-25T16:00:00Z','active','high','Adjacent Globalso/Z.M.LI campaign; own weifile (4.2-4.3 KB; b5ae5900.../8682c672...), own chain aj.*, channels Z.M.LI/A.M.GX/P.X.KZ/E.Z.AZ; Cloudflare NS chad/nadia; public Ohey attribution to Globalso/REC ADM family; no O.E.KI overlap.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-laoj','L.A.OJ tenants (woyao1688.top, auuabuub.top, abcmakemoney8.com, 9ncqaz4ofzqaup7.icu)',['phishing','staging'],['woyao1688.top','auuabuub.top','admin.auuabuub.top','abcmakemoney8.com','9ncqaz4ofzqaup7.icu'],'2026-11-01T00:00:00Z','2026-12-25T16:00:00Z','active','medium','Adjacent L.A.OJ deployment/tenant cluster; woyao uses atrustdns (huron/tyree, same provider as tracked shells but different pair); auuabuub/9ncqaz linked via IP 38.76.181.136 + cert SAN; no shared O.E.KI cert/IP/NS-pair/channel/C2/payload; channel L.A.OJ is a tenant code also seen in Ohey REC ADM context.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-f3dlv','f3dlvbk5edo5s57.icu cluster (channel Q.J.09)',['staging','phishing'],['f3dlvbk5edo5s57.icu','bflcios.cc','lx4vb9ey1824rtl.icu','oskal2.cc'],'2026-12-20T00:00:00Z','2026-12-25T16:00:00Z','unknown','medium','Adjacent Q.J.09 deployment; Cloudflare 522; exact Cloudflare NS pair coleman/yolanda = same as J.I.N2 (possible J.I.N2-account link), not O.E.KI; no O.E.KI overlap.',['3/evidence/derived/ct-osint.md','3/evidence/derived/dns-whois.md']),
 ('cand-0nfbr','0nfbrjhtnxogiho.icu (channel R.A.UA; suspended)',['phishing','staging'],['0nfbrjhtnxogiho.icu','pdacas4zxgh8um5.icu'],'2026-12-15T00:00:00Z','2026-12-25T16:00:00Z','suspended','medium','clientHold since 2026-12-24T12:01:07Z; NS suspended-domain.com; NXDOMAIN; adjacent R.A.UA deployment; no O.E.KI overlap.',['3/evidence/derived/dns-whois.md','3/evidence/derived/ct-osint.md']),
 ('cand-supleaderkim','supleaderkim.click (channel PBMP2E; thumbmark fingerprinting)',['phishing','staging'],['supleaderkim.click','182.16.54.20'],'2026-12-01T00:00:00Z','2026-12-25T16:00:00Z','active','medium','Adjacent PBMP2E deployment; gated 28 KB weifile + thumbmark.js; /statistic/t; C2 self; no O.E.KI overlap.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-asdf3','asdf3.xyz (channel 8TZ41S)',['phishing','staging'],['asdf3.xyz','104.238.141.119'],'2026-12-01T00:00:00Z','2026-12-25T16:00:00Z','unknown','medium','Adjacent 8TZ41S deployment; Vultr 104.238.141.119; direct fetch timed out; no O.E.KI overlap.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-seddatao','seddatao.shop / seddatat.shop / managerdata.shop / 1fz5rysiddcwml8.icu (V.L.X9)',['phishing','staging'],['seddatao.shop','seddatat.shop','managerdata.shop','1fz5rysiddcwml8.icu','156.254.20.148'],'2026-11-20T00:00:00Z','2026-12-25T16:00:00Z','active','medium','Adjacent V.L.X9 cluster on 156.254.20.148 (Stack Network HK); shared cert SANs; no O.E.KI overlap.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md','3/evidence/derived/dns-whois.md']),
 ('cand-solidgate','solidgatedomain.com / egiftcenter.com (separate VT-reported operator)',['phishing','staging'],['solidgatedomain.com','egiftcenter.com'],'2026-10-23T00:00:00Z','2026-12-25T16:00:00Z','retired','high','NXDOMAIN; NS moved to ezydomain 2026-12-23; VT public report attributes to different operator (ai2.0neclaw.com, feedbuzzly.com, etc.); not O.E.KI.',['3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-aeg-apim','aeg-apim-prd-001.azure-api.net (iOS 26/27 staging/fuzzing target)',['staging','unknown'],['aeg-apim-prd-001.azure-api.net','aeg-apim-prd-001-westeurope-01.regional.azure-api.net','20.13.41.108'],'2026-12-17T00:00:00Z','2026-12-25T16:00:00Z','unknown','low','Azure APIM staging host with kit paths /ios26/, /26x/, /27x/, /rce/, /ds/; newest scans are automated fuzzing (method=api); no O.E.KI strings/cert/IP; bodies unavailable; no evidence of operational iOS 26 chain or O.E.KI link.',['2/ANALYSIS.md','3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-hsylc888','hsylc888.com previous cluster (clientHold)',['phishing','command-and-control'],['hsylc888.com','www.hsylc888.com','c2.hsylc888.com','admin.hsylc888.com'],'2026-07-29T16:07:55Z','2026-12-25T16:00:00Z','suspended','high','clientHold updated 2026-11-18; NXDOMAIN; cert SAN admin/c2/www/apex; previous cluster recorded as 类似 in baseline but no shared cert/IP/NS-pair/channel/C2/payload with O.E.KI; excluded.',['2/ANALYSIS.md','3/evidence/derived/ct-osint.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
 ('cand-baoz3','baoz3.top dead legacy landing',['phishing'],['baoz3.top','usdt-1063893959.ap-southeast-1.elb.amazonaws.com'],'2026-11-03T00:00:00Z','2026-12-25T16:00:00Z','retired','high','CNAME to dead AWS ELB; NXDOMAIN; no O.E.KI cert/IP/channel/C2; dead legacy landing (J.I.N2-era).',['2/ANALYSIS.md','3/evidence/derived/ct-osint.md']),
 ('cand-dkj84','dkj84dkfgljf74.vip (legacy/inactive shared-host landing)',['phishing'],['dkj84dkfgljf74.vip','156.225.81.133'],'2026-11-03T00:00:00Z','2026-12-25T16:00:00Z','active_no_injection','high','Resolves 156.225.81.133 (shared Turing host with many gambling/CN names); page live 89,116 B title 热文资讯…, no O.E.KI iframe/chain keywords; TrustAsia cert with 46 SANs incl. *-ai.com/.vip typosquats; legacy/inactive; not O.E.KI.',['2/ANALYSIS.md','3/evidence/derived/ct-osint.md','3/evidence/derived/http-c2-backend.md']),
 ('cand-zqykfz','zqykfz.cn registration-email overlap only',['unknown'],['zqykfz.cn'],'2025-01-01T00:00:00Z','2026-12-25T16:00:00Z','unknown','low','Shares registrant email 477454251@qq.com with tracked shells, but different registrant company, standard Alibaba NS, app/CDN subdomains; no shared cert/IP/NS-pair/channel/payload; likely shared registration/agency contact; not campaign infra.',['2/whois-2026-12-24.txt','3/evidence/derived/ct-osint.md']),
 ('cand-gklate','gklate.cn ICP-filing lead only',['unknown'],['gklate.cn'],'2026-12-17T00:00:00Z','2026-12-25T16:00:00Z','unknown','low','No A; different registrant (广州市默北网络科技有限公司; 1428421@qq.com), NS onclouddns; ICP aggregator links it to wtyubz ICP company; no O.E.KI cert/IP/channel/payload; not campaign infra.',['2/icp-wtyubz-2026-12-24.txt','3/evidence/derived/ct-osint.md']),
 ('cand-adult-network','Generic adult/gambling mirror network (no O.E.KI iframe) — excluded cluster',['phishing'],['99re.com','99re.eth.limo','99jj54.com','99jj34.com','gdh288.com','fcw1.site','gc11mzg.lol','pp.vpp55.com','qxx556.com','zzn44.com','www.99re.me'],'2021-09-02T00:00:00Z','2026-12-25T16:00:00Z','active','high','Generic adult-video/gambling mirror/ad network tied to the same 久久热/青娱乐/YJizz templates/favicons/ad domains as the included landing pages. Excluded because these domains do NOT directly carry the O.E.KI iframe; shared adult-network fingerprints (favicon 522bd317..., cnzz 1281020458, 51.la K0M7jJZ2aLak9nj3/K0MAVX1RpD0hvyX2, ad domains) are NOT O.E.KI attribution bridges. Only the 8 specific pages with direct O.E.KI iframe overlap are in the main graph (as lure/injection nodes).',['3/evidence/derived/http-lure.md','3/evidence/derived/unattributed-candidates-2026-12-25.md']),
]

CAND_KEYS = {}
for key,name,types,aliases,fs,ls,status,priority,excl,ev in CANDIDATES:
    oid = sid('infrastructure', key)
    obj = v21.Infrastructure(
        id=oid, name=name,
        description=f'UNATTRIBUTED CANDIDATE — EXCLUDED FROM MAIN GRAPH. {excl}',
        infrastructure_types=types, aliases=aliases,
        kill_chain_phases=[{'kill_chain_name':'mitre-attack','phase_name':'resource-development'},{'kill_chain_name':'mitre-attack','phase_name':'initial-access'}],
        first_seen=fs, last_seen=ls, confidence=60, created=NOW, modified=NOW, created_by_ref=IDENT_ID,
        object_marking_refs=[TLP['amber']], allow_custom=True,
        x_attribution_scope='unattributed_candidate', x_attribution_status='not_attributed_to_oeki',
        x_excluded_from_main_graph=True, x_exclusion_reason=excl, x_priority=priority, x_status=status,
        x_admiralty='B2', x_evidence_grade='multi_source_agreement', x_evidence_refs=ev,
        x_provenance={'sources':['ct-osint / dns-whois / http-lure / http-c2-backend 2026-12-25'],'collection_method':'CT/URLScan/Shodan/WHOIS/DNS/HTTP GET (no login, no exploitation)','collected_at':NOW,'evidence':ev},
    )
    add(obj); CAND_KEYS[key] = oid

# Candidate domain/IP/URL SCOs and resolution links (compact)
CAND_SCO = {
 'jx9adrpc5z8094di7.net':('cand-jin2',),
 'kfsdljlows.com':('cand-jin2',),
 'unlockbrieff.com':('cand-jin2',),
 'trxusdtvip.com':('cand-trxusdtvip',), 'trxusdtvip.vip':('cand-trxusdtvip',), 'trx1.lol':('cand-trx1lol',), 'trx3.lol':('cand-trx1lol',), 'meetyou.lol':('cand-trx1lol',),
 'cbo38.org':('cand-cbo38',), 'hlwi17.com':('cand-cbo38',),
 'ayxpg.com':('cand-ayxpg',), 'admin.ayxpg.com':('cand-ayxpg',),
 'i9top.com':('cand-i9top',), 'xingxingyouxi.com':('cand-i9top',), 'songsongwang.com':('cand-i9top',),
 'qd.scriptcachehub.com':('cand-globalso',), 'scriptcachehub.com':('cand-globalso',), 'qd.cloudfff.com':('cand-globalso',), 'cloudfff.com':('cand-globalso',), 'qd.typescripthub.com':('cand-globalso',), 'typescripthub.com':('cand-globalso',),
 'woyao1688.top':('cand-laoj',), 'auuabuub.top':('cand-laoj',), 'abcmakemoney8.com':('cand-laoj',), '9ncqaz4ofzqaup7.icu':('cand-laoj',),
 'f3dlvbk5edo5s57.icu':('cand-f3dlv',), '0nfbrjhtnxogiho.icu':('cand-0nfbr',), 'supleaderkim.click':('cand-supleaderkim',), 'asdf3.xyz':('cand-asdf3',),
 'seddatao.shop':('cand-seddatao',), '156.254.20.148':('cand-seddatao',),
 'solidgatedomain.com':('cand-solidgate',), 'aeg-apim-prd-001.azure-api.net':('cand-aeg-apim',),
 'hsylc888.com':('cand-hsylc888',), 'baoz3.top':('cand-baoz3',), 'dkj84dkfgljf74.vip':('cand-dkj84',),
 'zqykfz.cn':('cand-zqykfz',), 'gklate.cn':('cand-gklate',),
 '99re.com':('cand-adult-network',), '99re.eth.limo':('cand-adult-network',), '99jj54.com':('cand-adult-network',), '99jj34.com':('cand-adult-network',), 'gdh288.com':('cand-adult-network',), 'fcw1.site':('cand-adult-network',), 'gc11mzg.lol':('cand-adult-network',), 'pp.vpp55.com':('cand-adult-network',), 'qxx556.com':('cand-adult-network',), 'zzn44.com':('cand-adult-network',),
}
for val, owners in CAND_SCO.items():
    is_ip = all(c.isdigit() or c=='.' for c in val)
    cls = v21.IPv4Address if is_ip else v21.DomainName
    typ = 'ipv4-addr' if is_ip else 'domain-name'
    oid = sid(typ, val)
    add(cls(id=oid, value=val, created=NOW, modified=NOW, created_by_ref=IDENT_ID, object_marking_refs=[TLP['amber']], allow_custom=True, x_attribution_scope='unattributed_candidate', x_evidence_refs=['3/evidence/derived/unattributed-candidates-2026-12-25.md','3/evidence/derived/ct-osint.md'], x_provenance={'sources':['ct-osint / dns-whois 2026-12-25'],'collection_method':'DNS + CT/URLScan/WHOIS + HTTP GET (static)','collected_at':NOW}))
    for o in owners:
        rel = v21.Relationship(id=sid('relationship', f'consists-of|{o}|{oid}'), relationship_type='consists-of', source_ref=CAND_KEYS[o], target_ref=oid, description=f'Candidate {o} includes {val}', confidence=80, created=NOW, modified=NOW, created_by_ref=IDENT_ID, object_marking_refs=[TLP['amber']], allow_custom=True, x_evidence_refs=['3/evidence/derived/unattributed-candidates-2026-12-25.md'])
        add(rel)

# key candidate IPs
for val, owners in [('207.2.122.86',['cand-ayxpg']),('38.55.252.131',['cand-trx1lol']),('18.162.152.59',[]),('8.216.40.189',['cand-trxusdtvip'])]:
    if not owners: continue
    oid = sid('ipv4-addr', val)
    add(v21.IPv4Address(id=oid, value=val, created=NOW, modified=NOW, created_by_ref=IDENT_ID, object_marking_refs=[TLP['amber']], allow_custom=True, x_attribution_scope='unattributed_candidate', x_evidence_refs=['3/evidence/derived/dns-whois.md','3/evidence/derived/ct-osint.md'], x_provenance={'sources':['dns-whois / ct-osint 2026-12-25'],'collection_method':'DNS/WHOIS/InternetDB','collected_at':NOW}))
    for o in owners:
        add(v21.Relationship(id=sid('relationship', f'consists-of|{o}|{oid}'), relationship_type='consists-of', source_ref=CAND_KEYS[o], target_ref=oid, description=f'Candidate {o} includes IP {val}', confidence=80, created=NOW, modified=NOW, created_by_ref=IDENT_ID, object_marking_refs=[TLP['amber']], allow_custom=True, x_evidence_refs=['3/evidence/derived/dns-whois.md']))

# report for candidates
content = [oid for oid in ORDER if ALL[oid].get('type') not in ('marking-definition','extension-definition','identity','report')]
REP_ID = sid('report','unattributed-candidates-2026-12-25')
add(v21.Report(id=REP_ID, name='Unattributed candidates and exclusion reasons — O.E.KI 49646 recon (2026-12-25)', description='Separate candidate registry. NO object in this bundle is linked to the O.E.KI campaign via uses/attributed-to/indicates; all are excluded from the main graph for the reasons stated in x_exclusion_reason.', report_types=['threat-report'], published=NOW, created=NOW, modified=NOW, created_by_ref=IDENT_ID, object_refs=content, object_marking_refs=[TLP['amber']], allow_custom=True, x_attribution_scope='unattributed_candidates_only', x_excludes_from_main_graph=True, x_evidence_refs=['3/evidence/derived/unattributed-candidates-2026-12-25.md','3/evidence/derived/ct-osint.md'], x_provenance={'sources':['ct-osint','dns-whois','http-lure','http-c2-backend 2026-12-25'],'collection_method':'static OSINT + DNS/WHOIS/HTTP GET; no exploitation/login','collected_at':NOW}))

bundle = {'type':'bundle','id':'bundle--'+str(uuid.uuid5(NS,'bundle-candidates-2026-12-25')),'objects':[ALL[oid] for oid in ORDER]}
out = OUT_DIR/'oeki-unattributed-candidates-bundle-2026-12-25.json'
out.write_text(json.dumps(bundle, indent=1, ensure_ascii=False))
# sanity: no uses/attributed-to/indicates SRO to campaign in candidate bundle
bad = [o for o in bundle['objects'] if o['type']=='relationship' and o['relationship_type'] in ('uses','attributed-to','indicates')]
print('candidate objects', len(ORDER), 'bad_links', len(bad), 'size', out.stat().st_size)

json.dump({'generated_utc':NOW,'bundle':str(out.relative_to(ROOT)),'counts':{'infrastructure':sum(1 for o in bundle['objects'] if o['type']=='infrastructure'),'domains':sum(1 for o in bundle['objects'] if o['type']=='domain-name'),'ips':sum(1 for o in bundle['objects'] if o['type']=='ipv4-addr'),'relationships':sum(1 for o in bundle['objects'] if o['type']=='relationship'),'objects':len(bundle['objects'])},'no_attribution_links':len(bad)==0}, open(OUT_DIR/'candidates-bundle-summary.json','w'), indent=1)
print('DONE')