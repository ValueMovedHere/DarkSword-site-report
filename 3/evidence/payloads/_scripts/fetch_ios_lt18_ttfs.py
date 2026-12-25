#!/usr/bin/env python3
import os, json, time, random, importlib.util
ROOT=os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec=importlib.util.spec_from_file_location('fc', os.path.join(ROOT,'_scripts','fetch_current.py'))
fc=importlib.util.module_from_spec(spec); spec.loader.exec_module(fc)
host='ttfs.wtyubz.top'; hdir=os.path.join(ROOT,'ttfs_wtyubz_top','ios_lt18'); os.makedirs(hdir, exist_ok=True)
jar=os.path.join(ROOT,'ttfs_wtyubz_top','.cookies.txt')
cands=['bef10a7c014b826e9dd645984e80baf313c1635f.js','4a75f0551eba446b4fa35127024a84b71d9688d6.js','3fd66b32c44150acff3dcb80f86c759574148ed5.js','17480ecc0120292fb6b8b19f2fa134385dcfd0fd.js','7a7d99099b035b2c6512b6ebeeea6df1ede70fbb.min.js','f6377d5d458183d41c5fd99661c5a306b42c6255.js','3bc0f6865c0476c0a98a76cb9924d6b3972df591.js','6beef463953ff422511395b79735ec990bed65f4.js','8c4451cf1258f9a8d6a8af27864f111fd69a0e99.js','ff4f3cb4711fb364b52de5ab04a8f83140466f89.js','46ecd515ac9e99ef0603063db39303a0fd849632.js','5ff38f5342bb3c931bc504d6fa3523d0c8865b93.js','8835419f53fa3b270c8928d53f012d4c28b29ea4.js','9af53c1bb40f0328841df6149f1ef94f5336ae11.js']
new=[]; logp=os.path.join(ROOT,'requests-ios_lt18-ttfs.jsonl')
for c in cands:
    url='https://'+host+'/channel/O.E.KI/weifile/'+c
    out=os.path.join(hdir,c); hdr=out+'.headers.txt'
    m=fc.one(url,out,hdr,jar,tag='index-remote-derived')
    new.append(m)
    open(logp,'a').write(json.dumps(m,sort_keys=True)+'\n')
    print(m['timestamp_start_utc'],url,'code',m.get('curl_metrics',{}).get('http_code'),'bytes',m['body_bytes'],'sha',str(m['body_sha256'])[:16], flush=True)
    time.sleep(1.5+random.uniform(0,0.7))
json.dump(new, open(os.path.join(ROOT,'requests-ios_lt18-ttfs.json'),'w'), indent=2, sort_keys=True)
print('DONE',len(new))
