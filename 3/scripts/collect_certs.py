#!/usr/bin/env python3
import glob, os, json, hashlib, base64, re
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.backends import default_backend

def parse_pem_bytes(b):
    try:
        c=x509.load_pem_x509_certificate(b, default_backend())
    except Exception:
        return None
    return cert_obj(c, source='pem')

def cert_obj(c, source='', path=''):
    der=c.public_bytes(serialization.Encoding.DER)
    sha=hashlib.sha256(der).hexdigest()
    d={}
    d['sha256']=sha
    d['serial_hex']=format(c.serial_number,'X')
    d['subject']=c.subject.rfc4514_string()
    d['issuer']=c.issuer.rfc4514_string()
    d['not_before']=c.not_valid_before_utc.strftime('%Y-%m-%dT%H:%M:%SZ')
    d['not_after']=c.not_valid_after_utc.strftime('%Y-%m-%dT%H:%M:%SZ')
    try:
        san=c.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        d['sans']=[str(x) for x in san.get_values_for_type(x509.DNSName)]
    except Exception:
        d['sans']=[]
    # CN
    try:
        d['common_name']=c.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)[0].value
    except Exception:
        d['common_name']=None
    d['source']=source
    d['pem_path']=path
    return d

certs={}
def add(d):
    if not d: return
    key=d['sha256']
    if key not in certs:
        certs[key]=d
    else:
        if d.get('pem_path') and not certs[key].get('pem_path'):
            certs[key]['pem_path']=d['pem_path']

# PEMs from active TLS evidence (leaf only)
for pat in ['3/evidence/tls/*.pem','3/evidence/payloads/_analysis/tls/*.pem','3/evidence/tls/lure-delivery/**/*.pem']:
    for f in glob.glob(pat, recursive=True):
        base=os.path.basename(f).lower()
        if any(x in base for x in ['chain','intermediate','ca']): continue
        try: b=open(f,'rb').read()
        except: continue
        if b.count(b'BEGIN CERTIFICATE')!=1: continue
        d=parse_pem_bytes(b)
        if d: d['pem_path']=f; d['source']='active_tls'; add(d)

# CT files with embedded cert
for f in glob.glob('2/ct/*.json')+glob.glob('3/evidence/ct/certspotter/*.json')+glob.glob('0/*.json'):
    try: data=json.load(open(f))
    except: continue
    if not isinstance(data,list): continue
    for x in data:
        if isinstance(x,dict) and isinstance(x.get('cert'),dict) and x['cert'].get('data'):
            try:
                der=base64.b64decode(x['cert']['data'])
                c=x509.load_der_x509_certificate(der, default_backend())
                d=cert_obj(c, source='ct:'+os.path.basename(f), path='')
                add(d)
            except Exception: pass
        elif isinstance(x,dict) and x.get('cert_sha256') and x.get('not_before'):
            # CT without cert body: minimal record
            san=[n for n in x.get('dns_names',[])]
            iss=x.get('issuer',{}).get('name') if isinstance(x.get('issuer'),dict) else x.get('issuer')
            d={'sha256':x['cert_sha256'],'serial_hex':None,'subject':None,'issuer':iss,'not_before':x.get('not_before'),'not_after':x.get('not_after'),'sans':san,'common_name':san[0] if san else None,'source':'ct_meta:'+os.path.basename(f),'pem_path':''}
            add(d)

# add known C2 serial/fingerprint detail from repo TLS snapshot
extra={
 '49b6e878a5629ace10e5ba1f49ed35d80c2c5c924b207d6828e88d4d9f1360cf': {'serial_hex':'055BE2BCCAAFF56ED6DF82AC08FE4B570856','subject':'CN=37ole7no82xtgse.icu','issuer':"C=US, O=Let's Encrypt, CN=YR2",'not_before':'2026-12-22T16:05:50Z','not_after':'2027-03-22T16:05:49Z','sans':['37ole7no82xtgse.icu','ryh0o60i5lem3xs.icu']},
 '64ec6ad07bd53a171ab7530d9b975bab88fded76f78058bac79940bd88ba0f3c': {'serial_hex':'05D0748F2C7E76324DE72B820FDA9C3D83D5','subject':'CN=asfdgf.kjd-ptd.com','issuer':"C=US, O=Let's Encrypt, CN=YR2",'not_before':'2026-10-31T10:38:27Z','not_after':'2027-01-29T10:38:26Z','sans':['asfdgf.kjd-ptd.com']},
 '6ff4af467320e8d2cff3a30fdbdbe1788a41ef0340ccb8cef8ebc191fe1dcbaa': {'serial_hex':'055D4DFEE7A905E74F3A4A74A6C6F654867B','subject':'CN=*.wtyubz.top','issuer':"C=US, O=Let's Encrypt, CN=YE2",'not_before':'2026-12-17T06:55:10Z','not_after':'2027-03-17T06:55:09Z','sans':['*.wtyubz.top','wtyubz.top']},
 '1bf1650e5e286980b7bf92a275cd020d1794f1d4040c80534cb377e5b74002c3': {'serial_hex':'056D9983FA987DA153F7505D01B8033F1728','subject':'CN=*.dzhkfz.cn','issuer':"C=US, O=Let's Encrypt, CN=YE2",'not_before':'2026-12-13T09:34:40Z','not_after':'2027-03-13T09:34:39Z','sans':['*.dzhkfz.cn','dzhkfz.cn']},
 '25bd693555996dce6b714ae0f944681bdc49a89e13fc19dcb357b2e6f3e19e7f': {'serial_hex':None,'subject':'CN=37ole7no82xtgse.icu','issuer':"C=US, O=Let's Encrypt, CN=YR2",'not_before':'2026-10-23T05:21:33Z','not_after':'2027-01-21T05:21:32Z','sans':['37ole7no82xtgse.icu','ryh0o60i5lem3xs.icu']},
}
for sha,ex in extra.items():
    if sha in certs:
        for k,v in ex.items():
            if v is not None: certs[sha][k]=v
    else:
        certs[sha]={'sha256':sha,'source':'repo_tls_snapshot','pem_path':'2/tls-2026-12-24.txt',**ex}

out=sorted(certs.values(), key=lambda d:(d.get('not_before') or '', d['sha256']))
json.dump({'generated_utc':'2026-12-25T16:10:00Z','count':len(out),'certs':out}, open('3/evidence/derived/cert-catalog-2026-12-25.json','w'), indent=1)
print('certs',len(out))
for d in out:
    print(d.get('not_before'), '|', d.get('common_name'), '|', ','.join(d.get('sans',[]))[:80], '|', (d.get('issuer') or '')[:40], '|', d['sha256'][:16], '|', d.get('serial_hex'))
