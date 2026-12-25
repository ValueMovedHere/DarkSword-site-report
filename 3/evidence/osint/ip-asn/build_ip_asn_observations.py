#!/usr/bin/env python3
"""Merge raw IP/ASN/reverse-IP evidence into ip-asn-observations-2026-12-25.json."""
import json, os, re, glob, datetime
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw')
def read(p):
    try: return open(p,encoding='utf-8',errors='replace').read()
    except Exception: return ''
def parse_ptr(txt):
    return [x.rstrip('.').lower() for x in re.findall(r'IN\s+PTR\s+([^\s]+)', txt)]
def load_json_with_header(txt):
    if not txt: return None, None
    st=re.search(r'http_status=(\d+)', txt.split('\n',1)[0])
    status=int(st.group(1)) if st else None
    body=txt.split('\n',1)[1] if txt.startswith('#') and '\n' in txt else txt
    try: return status, json.loads(body)
    except Exception: return status, None
ips=sorted(set(re.match(r'^(\d+\.\d+\.\d+\.\d+)\.', os.path.basename(f)).group(1) for f in glob.glob(os.path.join(RAW,'*.cymru.txt')) if re.match(r'^(\d+\.\d+\.\d+\.\d+)\.', os.path.basename(f))), key=lambda s:[int(x) for x in s.split('.')])
ipapi={}
for f in sorted(glob.glob(os.path.join(RAW,'ip-api-batch-*.json'))):
    _,j=load_json_with_header(read(f))
    if isinstance(j,list):
        for row in j: ipapi[row.get('query')]=row
hostmap={}
dnsobs=os.path.join(BASE,'..','..','derived','dns-observations-2026-12-25.json')
if os.path.exists(dnsobs):
    try:
        h=json.load(open(dnsobs))['hosts']
        for host,rec in h.items():
            for t in ('A','AAAA'):
                for ip in rec.get(t,{}).get('records',[]): hostmap.setdefault(ip,[]).append(host)
    except Exception: pass
SHARED_PREFIXES={'AS24429':'Alibaba Cloud ESA / Taobao CDN edge (shared)','AS13335':'Cloudflare anycast edge (shared)','AS8075':'Microsoft Azure API Management (shared service)'}
OVERRIDES={
 '8.216.40.189':'dedicated to trx cluster: Alibaba Cloud SG host; InternetDB/DNS hostnames are trxusdtvip.com/.vip, fdgdfgdgh.info, hvnxxldmzj70xcu.icu, yjulcvyk6z60wsh.icu, jcimdkrj7hp1qv4.icu, 2zem3e5c3n8gr8h.icu, 555590kn90b4f44.icu; no unrelated co-tenants observed',
 '156.254.20.148':'dedicated to adjacent seddata*/managerdata cluster: seddatao.shop, seddatat.shop, managerdata.shop, 1fz5rysiddcwml8.icu (+www) and PTR only; no unrelated co-tenants observed',
 '103.112.97.105':'adjacent cluster origin (AROSSCloud HK): qd.cloudfff.com + aj.cloudfff.com resolve here; InternetDB lists adm.typescripthub.com. cloudfff/scriptcachehub/typescripthub share CF NS pair CHAD/NADIA. Likely dedicated VPS for that adjacent cluster, not general shared hosting',
 '186.241.66.37':'adjacent cluster origin (AROSSCloud LA): InternetDB lists adm.scriptcachehub.com; qd/adm/aj/nav.scriptcachehub.com currently resolve via Cloudflare proxy. Likely dedicated VPS for the qd.scriptcachehub deployment',
 '47.76.127.217':'Alibaba Cloud (AS45102) shared ingress/parking address for expired.hichina.com CNAME (sddfgth.top etc.); no InternetDB data; not a campaign origin',
 '47.91.170.222':'Alibaba Cloud (AS45102) shared ingress/parking address for expired.hichina.com CNAME; InternetDB lists inbounds.trafficmanager.net; not a campaign origin',
 '8.218.208.240':'Alibaba Cloud (AS45102) shared address for expired.hichina.com CNAME; InternetDB lists unrelated paysdk.baidu.com; not a campaign origin',
 '54.254.139.54':'no InternetDB data (HTTP 404); only PTR ec2-54-254-139-54.ap-southeast-1.compute.amazonaws.com; cannot assess co-tenancy; historical C2 IP (AWS ap-southeast-1)',
 '18.162.152.59':'shared EC2 hosting: prior 2026-12-24 reverse-IP data listed many unrelated co-hosted domains; current InternetDB returns only PTR; sgx.hsykfz.cn is one tenant',
 '64.32.9.195':'Sharktech PTR customer.sharktech.net; no co-hosted names in current InternetDB, but generic customer PTR and shared-hosting provider; cannot confirm dedicated',
 '170.178.180.235':'shared hosting: PTR slot5.whateverwhen.com is an unrelated name; 99re.me is a tenant on shared Sharktech server',
 '156.225.81.133':'shared hosting: dozens of unrelated gambling/Chinese domains in InternetDB (e.g. 66219zy.vip, tk88567kj.com); dkj84dkfgljf74.vip is one tenant',
 '3.0.239.81':'appears dedicated C2 EC2 instance (AWS ap-southeast-1): InternetDB hostnames only PTR + asfdgf.kjd-ptd.com; no unrelated co-hosted names observed',
 '95.40.1.80':'appears dedicated/low co-tenancy EC2 instance (AWS ap-east-1 HK): InternetDB hostnames only PTR; only beian.ajhsftee.top observed; no co-hosted names',
 '207.2.122.86':'appears dedicated VPS (Layer Marketing SG): InternetDB hostnames only admin.ayxpg.com + provider PTR; ayxpg.com also resolves here',
 '38.55.252.131':'appears dedicated VPS (Cloudvalley MY) for trx cluster: InternetDB hostnames trx1.lol, trx3.lol, meetyou.lol; no unrelated co-tenants observed',
 '64.90.30.192':'appears dedicated/low co-tenancy (NetLab Global HK): InternetDB hostnames only unlockbrieff.com + www.unlockbrieff.com; J.I.N2 landing origin',
 '38.76.181.136':'appears dedicated to L.A.OJ adjacent cluster (cognetcloud): InternetDB only admin.auuabuub.top; DNS hosts auuabuub.top, 9ncqaz4ofzqaup7.icu, admin.auuabuub.top',
 '182.16.54.20':'appears dedicated/low co-tenancy VPS (Netsec HK): InternetDB only supleaderkim.click',
 '104.238.141.119':'appears dedicated/low co-tenancy VPS (Vultr): InternetDB www.asdf3.xyz + asdf3.xyz + PTR',
 '119.13.90.233':'appears dedicated Huawei Cloud ECS: only campaign hosts admin-main/back-main.hsykfz.cn + provider PTR; ports 80/443/33060 in InternetDB',
 '94.74.105.12':'appears dedicated Huawei Cloud ECS: only campaign hosts admin-sh-a/back-sh-a/file-sh-a.hsykfz.cn + provider PTR; MySQL/MinIO/nginx ports in InternetDB',
 '94.74.125.84':'appears dedicated Huawei Cloud ECS: only campaign hosts admin-sh-a/back-sh-a/file-sh-a.shebvb.cn + provider PTR; MySQL/MinIO/nginx ports in InternetDB',
 '119.13.125.119':'appears dedicated Huawei Cloud ECS: only campaign hosts admin-main/back-main.shebvb.cn + provider PTR; ports 80/8888',
}
out={}
for ip in ips:
    r={'ip':ip,'hosts_from_dns_2026-12-25':sorted(set(hostmap.get(ip,[])))}
    c=read(os.path.join(RAW,ip+'.cymru.txt'))
    lines=[l for l in c.splitlines() if '|' in l and not l.startswith('#')]
    if len(lines)>=2:
        p=[x.strip() for x in lines[1].split('|')]
        if len(p)>=7:
            r['cymru']={'asn':'AS'+p[0],'bgp_prefix':p[2],'cc':p[3],'registry':p[4],'allocated':p[5],'as_name':p[6],'raw_file':'3/evidence/osint/ip-asn/raw/'+ip+'.cymru.txt'}
    st,info=load_json_with_header(read(os.path.join(RAW,ip+'.ipinfo.json')))
    if info: r['ipinfo']={'hostname':info.get('hostname'),'city':info.get('city'),'region':info.get('region'),'country':info.get('country'),'org':info.get('org'),'anycast':info.get('anycast'),'raw_file':'3/evidence/osint/ip-asn/raw/'+ip+'.ipinfo.json'}
    st,idb=load_json_with_header(read(os.path.join(RAW,ip+'.internetdb.json')))
    r['internetdb']={'http_status':st,'hostnames':(idb or {}).get('hostnames',[]) if isinstance(idb,dict) else [],'ports':(idb or {}).get('ports',[]) if isinstance(idb,dict) else [],'tags':(idb or {}).get('tags',[]) if isinstance(idb,dict) else [],'cpes':(idb or {}).get('cpes',[]) if isinstance(idb,dict) else [],'vulns':(idb or {}).get('vulns',[]) if isinstance(idb,dict) else [],'raw_file':'3/evidence/osint/ip-asn/raw/'+ip+'.internetdb.json'}
    if st==404: r['internetdb']['note']='no Shodan InternetDB data (HTTP 404)'
    st,rs=load_json_with_header(read(os.path.join(RAW,ip+'.ripestat.json')))
    if isinstance(rs,dict) and rs.get('data'):
        d=rs['data']; r['ripestat']={'prefix':d.get('resource'),'announced':d.get('announced'),'asns':[{'asn':a.get('asn'),'holder':a.get('holder')} for a in d.get('asns',[])],'related_prefixes':d.get('related_prefixes',[]),'raw_file':'3/evidence/osint/ip-asn/raw/'+ip+'.ripestat.json'}
    r['ptr_1.1.1.1']=parse_ptr(read(os.path.join(RAW,ip+'.ptr.dig.txt')))
    r['ptr_raw_file']='3/evidence/osint/ip-asn/raw/'+ip+'.ptr.dig.txt'
    if ip in ipapi:
        r['ip_api']={k:ipapi[ip].get(k) for k in ['status','country','regionName','city','isp','org','as','asname','reverse','mobile','proxy','hosting']}
    asn=(r.get('cymru') or {}).get('asn')
    own=set(r['hosts_from_dns_2026-12-25'])
    ptrs={p.lower() for p in r['ptr_1.1.1.1']}
    own_parents=set('.'.join(x.lower().split('.')[-2:]) for x in own if '.' in x)
    provider_suffixes=('hostedby.layer.ae','compute.hwclouds-dns.com','compute.amazonaws.com','trafficmanager.net','certfallback-esa.com','sharktech.net')
    extra=[]
    for h in r['internetdb']['hostnames']:
        hl=h.lower().rstrip('.')
        if hl in own or hl in ptrs: continue
        if '.'.join(hl.split('.')[-2:]) in own_parents: continue
        if any(hl.endswith(x) for x in provider_suffixes): continue
        extra.append(h)
    r['internetdb_unrelated_hostnames']=sorted(set(extra))
    if ip in OVERRIDES: r['sharing_assessment']=OVERRIDES[ip]
    elif asn in SHARED_PREFIXES: r['sharing_assessment']=SHARED_PREFIXES[asn]
    elif extra: r['sharing_assessment']='shared/co-tenanted hosting in passive data: '+str(len(set(extra)))+' unrelated hostname(s) in InternetDB, e.g. '+', '.join(sorted(set(extra))[:5])
    elif own: r['sharing_assessment']='appears dedicated / low co-tenancy in passive data (no unrelated co-hosted hostnames observed; hosts: '+', '.join(sorted(own)[:6])+')'
    else: r['sharing_assessment']='no current passive hosting data; unable to assess co-tenancy'
    out[ip]=r
v6=[]
try:
    v6=[x for x in json.load(open(os.path.join(BASE,'..','..','dns','resolved-ips-2026-12-25.json'))) if ':' in x]
except Exception: pass
json.dump({'generated_utc':datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),'ip_count':len(out),'ipv4_count':len(out),'ipv6_observed':{'count':len(v6),'prefix_note':'All 33 observed AAAA addresses fall in 2606:4700::/32 (Cloudflare anycast, AS13335); treated as shared CDN edge and not individually queried beyond DNS.','addresses':v6},'sources':['Team Cymru whois','ipinfo.io','ip-api.com batch','Shodan InternetDB','RIPEstat prefix-overview','reverse DNS via 1.1.1.1'],'ips':out}, open(os.path.join(BASE,'ip-asn-observations-2026-12-25.json'),'w'), indent=1, ensure_ascii=False)
print('wrote ip-asn-observations-2026-12-25.json ips=',len(out))
