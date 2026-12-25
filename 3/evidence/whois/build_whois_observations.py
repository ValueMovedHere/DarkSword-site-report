#!/usr/bin/env python3
"""Build WHOIS/RDAP observations JSON with registration/NS/registrar clusters and snapshot deltas."""
import json, os, re, collections, datetime
BASE=os.path.dirname(os.path.abspath(__file__))
p=json.load(open(os.path.join(BASE,'whois-rdap-parsed-2026-12-25.json')))['domains']
def norm_ns(ns):
    return sorted(set(x.rstrip('.').lower() for x in (ns or [])))
ns_clusters=collections.defaultdict(list); reg_clusters=collections.defaultdict(list)
for d,r in p.items():
    w=r.get('whois',{}); q=r.get('rdap',{})
    ns=norm_ns(w.get('nameservers') or (q.get('nameservers') if isinstance(q,dict) else []))
    ns_clusters[tuple(ns)].append(d)
    reg=w.get('registrar')
    if not reg and isinstance(q,dict):
        for e in q.get('entities',[]):
            if 'registrar' in (e.get('roles') or []):
                reg=','.join(e.get('vcard',{}).get('fn',[]))
    reg_clusters[reg or 'UNKNOWN'].append(d)
shared_ns=[{'nameservers':list(ns),'domains':sorted(ds),'count':len(ds)} for ns,ds in ns_clusters.items() if len(ds)>1 and ns]
shared_ns.sort(key=lambda x:(-x['count'],x['nameservers']))
# provider classification
def ns_provider(ns):
    s=' '.join(ns)
    if 'cloudflare' in s: return 'Cloudflare (per-account NS pair; shared pair strongly indicates same CF account)'
    if 'share-dns' in s: return 'share-dns.com/.net (Chinese DNS provider; aN/bN pairs differ per domain; shared pair possible account/batch link)'
    if 'atrustdns' in s: return 'atrustdns.com (Chinese DNS provider; shared across tracked shell set)'
    if 'dnsowl' in s: return 'NameSilo default DNS'
    if 'dyna-ns' in s: return 'Dynadot default DNS'
    if 'domaincontrol' in s: return 'GoDaddy default DNS'
    if 'spaceship' in s: return 'Spaceship default DNS'
    if 'hichina' in s or 'alidns' in s: return 'Alibaba Cloud DNS'
    if 'ezydomain' in s: return 'Dominet/EzyDomain DNS'
    if 'julydns' in s: return 'JulyDNS (July Name)'
    if 'dnspod' in s: return 'DNSPod'
    if 'suspended-domain' in s: return 'suspended-domain.com parking (registrar suspension)'
    if 'gname-dns' in s: return 'Gname hold DNS (clientHold)'
    return 'other'
for x in shared_ns: x['provider_note']=ns_provider(x['nameservers'])
# creation date clusters (same second/day)
created={}
for d,r in p.items():
    w=r.get('whois',{}); q=r.get('rdap',{})
    cr=w.get('created') or (q.get('events',{}).get('registration') if isinstance(q,dict) else None)
    if cr: created[d]=str(cr)
same_second=collections.defaultdict(list)
for d,cr in created.items():
    # normalize to seconds
    m=re.match(r'(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})',cr)
    if m: same_second[m.group(1)+'T'+m.group(2)].append(d)
creation_clusters=[{'timestamp':k,'domains':sorted(v)} for k,v in sorted(same_second.items()) if len(v)>1]
special=[]
for d,r in p.items():
    w=r.get('whois',{}); q=r.get('rdap',{})
    st=' '.join(w.get('status') or (q.get('status') if isinstance(q,dict) else []) or []).lower()
    if any(x in st for x in ['hold','suspend','autorenew','renewperiod']):
        special.append({'domain':d,'status':w.get('status') or q.get('status'),'updated':w.get('updated') or (q.get('events',{}).get('last changed') if isinstance(q,dict) else None),'nameservers':norm_ns(w.get('nameservers') or (q.get('nameservers') if isinstance(q,dict) else [])),'expires':w.get('expires') or (q.get('events',{}).get('expiration') if isinstance(q,dict) else None)})
changes=[
 {'domain':'sddfgth.top','change':'registry auto-renewed at expiry: updated 2026-09-15 -> 2026-12-25T02:00:11Z; expiry 2026-12-24 -> 2027-12-24T01:17:35Z; status ok+autoRenewPeriod; registry NS taurus/murray.atrustdns -> expirens3/expirens4.hichina.com; live DNS now CNAME expired.hichina.com -> Alibaba parking IPs 47.76.127.217/47.91.170.222/8.218.208.240. Not serving campaign content.','evidence':'raw/sddfgth.top.whois.txt, raw/sddfgth.top.rdap.json, 3/evidence/dns/dns-observations-2026-12-25.json'},
 {'domain':'0nfbrjhtnxogiho.icu','change':'NEW suspension after snapshot: clientHold + serverTransferProhibited + client*Prohibited, NS ns1/ns2.suspended-domain.com; updated 2026-12-24T12:01:07Z (snapshot 2026-12-24 05:45 UTC had not recorded hold); DNS NXDOMAIN 2026-12-25.','evidence':'raw/0nfbrjhtnxogiho.icu.whois-norec.txt, raw/0nfbrjhtnxogiho.icu.rdap.json'},
 {'domain':'walletc.me','change':'NEW suspension observed: clientHold + clientTransferProhibited, NS hold1/hold2.gname-dns.com; updated 2026-12-15T01:22:01Z; walletc.me and claim-eth.walletc.me NXDOMAIN 2026-12-25. J.I.N2 landing claim-eth.walletc.me effectively dead.','evidence':'raw/walletc.me.whois-norec.txt, raw/walletc.me.rdap.json'},
 {'domain':'ayxpg.com','change':'WHOIS updated 2026-12-25T08:42:00Z (same day as collection); Cloudflare authoritative NS but A record is direct origin 207.2.122.86 (admin.ayxpg.com same); URLScan 22-23 Dec recorded /rce_loader.js on admin.ayxpg.com. Treated as new active adjacent same-kit candidate, not attributed to O.E.KI.','evidence':'raw/ayxpg.com.whois-norec.txt, raw/ayxpg.com.rdap.json, 3/evidence/urlscan/domain-admin.ayxpg.com.json'},
 {'domain':'i9top.com','change':'updated 2026-12-24T03:41:48Z; registered 2026-01-01; CF NS COLETTE/CURT; 5 subdomains vmt/qfz/hgp/brk/ndswj resolve via CF; URLScan 2026-12-25 00:54-02:30Z observed /prlmezza/ on these hosts. Candidate adjacent/compromised; not attributed.','evidence':'raw/i9top.com.rdap.json, 3/evidence/urlscan/domain-i9top.com.json'},
 {'domain':'trx1.lol','change':'NEW domain created 2026-12-21T14:56:44Z (Dynadot), A 38.55.252.131; URLScan observed /assets/rce_loader.js and /assets/rce_worker_18.6.js 2026-12-25 10:11/11:50Z. Adjacent same-kit deployment; related trx3.lol/meetyou.lol in InternetDB. Not attributed to O.E.KI.','evidence':'raw/trx1.lol.whois-norec.txt, raw/trx1.lol.rdap.json, 3/evidence/urlscan/domain-trx1.lol.json'},
 {'domain':'dzhkfz.cn/hsykfz.cn/shebvb.cn/wtyubz.top/kjd-ptd.com/37ole.../ryh.../kfsdljlows.com/jx9adrpc.../zqykfz.cn','change':'No registry/registrant/NS changes vs 2026-12-24 snapshot for these checked roots (same registrants, shared 477454251@qq.com for CN set, same NS/registrar/expiry).','evidence':'2/whois-2026-12-24.txt vs raw/*.whois*.txt'},
 {'domain':'hsylc888.com','change':'No WHOIS change vs snapshot: clientHold, updated 2026-11-18T14:38:22Z; DNS apex/c2/www/admin NXDOMAIN on all 3 resolvers 2026-12-25.','evidence':'raw/hsylc888.com.whois-norec.txt, raw/hsylc888.com.rdap.json'},
 {'domain':'woyao1688.top','change':'WHOIS updated 2026-12-19T14:07:45Z; NS huron/tyree.ns.atrustdns.com (same NS provider as tracked shell-company set, though not same NS pair); A via Alibaba ESA. Potential adjacency/tooling link; not attributed.','evidence':'raw/woyao1688.top.whois.txt, raw/woyao1688.top.rdap.json'},
 {'domain':'auuabuub.top & 9ncqaz4ofzqaup7.icu','change':'Registered at the same second 2026-12-03T13:59:25Z, same registrar/NS (NameSilo/dnsowl), both resolve to 38.76.181.136; admin.auuabuub.top also on same IP. Strong same-batch link (adjacent L.A.OJ deployment).','evidence':'raw/auuabuub.top.whois.txt, raw/9ncqaz4ofzqaup7.icu.whois-norec.txt'},
 {'domain':'f3dlvbk5edo5s57.icu','change':'Shares exact Cloudflare NS pair COLEMAN/YOLANDA with J.I.N2 jx9adrpc5z8094di7.net and kfsdljlows.com; registered 2026-08-29 (before J.I.N2 chain files 2026-09-11); A via Cloudflare 104.21.90.239/172.67.162.204. Revises earlier unattributed classification toward J.I.N2 account/infra.','evidence':'raw/f3dlvbk5edo5s57.icu.whois-norec.txt, raw/f3dlvbk5edo5s57.icu.rdap.json'},
 {'domain':'scriptcachehub.com, cloudfff.com, typescripthub.com','change':'All three share exact Cloudflare NS pair CHAD/NADIA, linking the qd.scriptcachehub.com / qd.cloudfff.com / qd.typescripthub.com adjacent deployment cluster to one Cloudflare account; registrars differ (Dynadot, Dynadot, WebNic).','evidence':'raw/scriptcachehub.com.rdap.json, raw/cloudfff.com.rdap.json, raw/typescripthub.com.whois-norec.txt, raw/typescripthub.com.rdap.json'},
]
out={'generated_utc':datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
     'domain_count':len(p),
     'sources':['port-43 WHOIS (registry; recursive where fast, --no-recursion supplement for NameSilo/slow registrar domains)','RDAP: Verisign .com/.net, CentralNic .icu/.xyz/.lol, ZDNS .top, nic.vip, IdentityDigital .info/.me, Registry.click, GMoregistry .shop, PIR .org (not .cn; CNNIC has no RDAP)'],
     'ns_clusters_shared':shared_ns,
     'registrar_clusters':[{'registrar':r,'domains':sorted(ds)} for r,ds in sorted(reg_clusters.items(), key=lambda x:-len(x[1]))],
     'creation_same_second_clusters':creation_clusters,
     'special_status':special,
     'delays_vs_2026_12_24_snapshot':changes,
     'domains':p}
json.dump(out,open(os.path.join(BASE,'whois-rdap-observations-2026-12-25.json'),'w'),indent=1,ensure_ascii=False)
print('wrote whois-rdap-observations-2026-12-25.json domains=',len(p),'shared_ns=',len(shared_ns),'creation_clusters=',len(creation_clusters))
