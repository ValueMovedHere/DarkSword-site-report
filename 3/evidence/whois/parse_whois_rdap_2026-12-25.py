#!/usr/bin/env python3
"""Parse WHOIS + RDAP raw evidence into a combined structured JSON, 2026-12-25."""
import json, os, re, glob
BASE=os.path.dirname(os.path.abspath(__file__)); RAW=os.path.join(BASE,'raw')
targets=json.load(open(os.path.join(BASE,'whois-targets-2026-12-25.json')))['domains']
newcand=['i9top.com','trx1.lol','trxusdtvip.vip','seddatat.shop','managerdata.shop','fdgdfgdgh.info','hvnxxldmzj70xcu.icu','ymxim-shd.com']
seen={x['domain'] for x in targets}
for _d in newcand:
    if _d not in seen:
        targets.append({'domain':_d,'group':'candidate_new'})

def read(p):
    try: return open(p,encoding='utf-8',errors='replace').read()
    except: return ''

def parse_whois(txt):
    out={}
    if not txt: return out
    # strip leading/trailing whitespace on each line (registry/registrar outputs are indented)
    txt='\n'.join(l.strip() for l in txt.splitlines())
    def grab(pat):
        m=re.search(pat, txt, re.I|re.M)
        return m.group(1).strip() if m else None
    def grab_all(pat):
        return [m.strip() for m in re.findall(pat, txt, re.I|re.M)]
    out['registrar']=grab(r'^Registrar:[ \t]*(.+)$') or grab(r'^Sponsoring Registrar:[ \t]*(.+)$')
    out['registrar_whois_server']=grab(r'^Registrar WHOIS Server:[ \t]*(.+)$')
    out['registrar_iana']=grab(r'^Registrar IANA ID:[ \t]*(.+)$')
    out['created']=grab(r'^(?:Creation Date|Registration Time|Created On|created):[ \t]*(.+)$')
    out['updated']=grab(r'^(?:Updated Date|Last Updated On|last-update):[ \t]*(.+)$')
    out['expires']=grab(r'^(?:Registry Expiry Date|Expiration Time|Registry Expiry|Expiration Date):[ \t]*(.+)$')
    out['status']=grab_all(r'^(?:Domain Status|status):[ \t]*(.+?)(?:[ \t]+https?://\S+)?$')
    out['nameservers']=grab_all(r'^(?:Name Server|nserver):[ \t]*(.+)$')
    out['dnssec']=grab(r'^DNSSEC:[ \t]*(.+)$')
    out['registrant_name']=grab(r'^Registrant Name:[ \t]*(.+)$')
    out['registrant_org']=grab(r'^Registrant (?:Organization|Organisation):[ \t]*(.+)$') or grab(r'^Registrant:[ \t]*(.+)$')
    out['registrant_email']=grab(r'^Registrant (?:Contact )?Email:[ \t]*(.+)$')
    out['registrant_country']=grab(r'^Registrant Country:[ \t]*(.+)$')
    out['admin_email']=grab(r'^Admin Email:[ \t]*(.+)$')
    out['tech_email']=grab(r'^Tech Email:[ \t]*(.+)$')
    out['abuse_email']=grab(r'^(?:Registrar Abuse Contact Email|abuse-mailbox):[ \t]*(.+)$')
    out['abuse_phone']=grab(r'^(?:Registrar Abuse Contact Phone|abuse-c):[ \t]*(.+)$')
    out['registry_domain_id']=grab(r'^Registry Domain ID:[ \t]*(.+)$') or grab(r'^ROID:[ \t]*(.+)$')
    out['whois_database_update']=grab(r'^>>> Last update of WHOIS database:[ \t]*(.+?)[ \t]*<<<$')
    out['raw_length']=len(txt)
    out['has_error_marker']=('ERROR ' in txt[:400] or 'Interrupted' in txt[:400])
    return out

def vcard(vc):
    res={}
    if not vc or len(vc)<2: return res
    for item in vc[1]:
        if isinstance(item,list) and len(item)>=4:
            name,params,typ,val=item[0],item[1],item[2],item[3]
            if name in ('fn','org','email','tel','adr'):
                res.setdefault(name,[]).append(val)
    return res

def parse_rdap(path):
    d=json.load(open(path))
    out={'source_url':d.get('url'),'final_url':d.get('final_url'),'http_status':d.get('http_status'),'queried_at_utc':d.get('queried_at_utc')}
    if 'note' in d: out['note']=d['note']; return out
    if d.get('http_status')!=200: out['error']=d.get('error') or ('HTTP '+str(d.get('http_status'))); return out
    try: j=json.loads(d['body'])
    except Exception as e: out['parse_error']=str(e); return out
    out['handle']=j.get('handle'); out['ldhName']=j.get('ldhName')
    out['status']=j.get('status')
    evs={e.get('eventAction'):e.get('eventDate') for e in j.get('events',[])}
    out['events']=evs
    out['nameservers']=[n.get('ldhName') for n in j.get('nameservers',[])]
    out['secureDNS']=j.get('secureDNS')
    ents=[]
    for ent in j.get('entities',[]):
        roles=ent.get('roles'); vc=vcard(ent.get('vcardArray'))
        rec={'roles':roles,'handle':ent.get('handle'),'vcard':vc}
        subs=[]
        for sub in ent.get('entities',[]):
            subs.append({'roles':sub.get('roles'),'handle':sub.get('handle'),'vcard':vcard(sub.get('vcardArray'))})
        if subs: rec['sub_entities']=subs
        ents.append(rec)
    out['entities']=ents
    out['rdap_terms']=bool(j.get('notices'))
    return out

combined={}
for item in targets:
    d=item['domain']; g=item['group']
    rec={'domain':d,'group':g}
    wrec=os.path.join(RAW,d+'.whois.txt'); wnr=os.path.join(RAW,d+'.whois-norec.txt')
    files=[]
    for p in (wrec,wnr):
        if os.path.exists(p): files.append(os.path.relpath(p,BASE))
    # choose whois: prefer recursive if not error; else norec
    chosen=None; chosen_name=None
    if os.path.exists(wrec):
        t=read(wrec)
        if 'ERROR TimeoutExpired' not in t and 'Interrupted' not in t[:600]:
            chosen=t; chosen_name='whois.txt'
    if chosen is None and os.path.exists(wnr):
        chosen=read(wnr); chosen_name='whois-norec.txt'
    if chosen is not None:
        rec['whois_source']=chosen_name
        rec['whois']=parse_whois(chosen)
    # include error info if recursive failed
    if os.path.exists(wrec) and 'ERROR TimeoutExpired' in read(wrec):
        rec['whois_recursive_attempt']='timed out at 25s; registry-only result used'
    rp=os.path.join(RAW,d+'.rdap.json')
    if os.path.exists(rp):
        rec['rdap']=parse_rdap(rp); files.append(os.path.relpath(rp,BASE))
    rec['raw_files']=files
    combined[d]=rec

outpath=os.path.join(BASE,'whois-rdap-parsed-2026-12-25.json')
json.dump({'generated_utc':'2026-12-25T15:52:00Z','domain_count':len(combined),'domains':combined}, open(outpath,'w'), indent=1, ensure_ascii=False)
print('domains',len(combined),'->',outpath)
for d,r in combined.items():
    w=r.get('whois',{}); q=r.get('rdap',{}); ev=q.get('events',{}) if isinstance(q,dict) else {}
    reg=''
    if isinstance(q,dict):
        for e in q.get('entities',[]):
            if 'registrar' in (e.get('roles') or []):
                reg=','.join(e.get('vcard',{}).get('fn',[]))
                abuse=''
                for s in e.get('sub_entities',[]):
                    if 'abuse' in (s.get('roles') or []): abuse=','.join(s.get('vcard',{}).get('email',[]))
                if abuse: reg+=' abuse='+abuse
    org=w.get('registrant_org') or w.get('registrant_name') or ''
    em=w.get('registrant_email') or ''
    created=w.get('created') or ev.get('registration')
    updated=w.get('updated') or ev.get('last changed')
    expires=w.get('expires') or ev.get('expiration')
    status=w.get('status') or (q.get('status') if isinstance(q,dict) else None)
    ns=w.get('nameservers') or (q.get('nameservers') if isinstance(q,dict) else None)
    print(f"{d:32s} | grp={r['group']:12s} | cr={str(created)[:10]:10s} up={str(updated)[:10]:10s} exp={str(expires)[:10]:10s} | {(w.get('registrar') or reg)[:38]:38s} | {str(status)[:45]:45s} | {org[:28]:28s} {em[:24]}")
