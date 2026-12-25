#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Validate the O.E.KI STIX 2.1 main and unattributed-candidates bundles (2026-12-25)."""
import json, sys, uuid, re
from collections import Counter
from pathlib import Path
import stix2
from stix2patterns.validator import run_validator
import jsonschema

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MAIN = ROOT/'3'/'stix'/'oeki-infrastructure-bundle-2026-12-25.json'
CAND = ROOT/'3'/'stix'/'oeki-unattributed-candidates-bundle-2026-12-25.json'
SCHEMA = json.load(open(ROOT/'3'/'stix'/'oeki-infrastructure-evolution.schema.json'))
TLP_IDS = {'marking-definition--94868c89-83c2-464b-929b-a1a8aa3c8487','marking-definition--bab4a63c-aed9-4cf5-a766-dfca5abac2bb','marking-definition--55d920b0-5e8b-4f79-9ee9-91f868d9b421','marking-definition--939a9414-2ddd-4d32-a0cd-375ea402b003','marking-definition--e828b379-4e03-4974-9ac4-e53a884c97c1'}
EXT_ID = 'extension-definition--60a3c5c5-0d10-413e-aab3-9e08dde9e88d'
EVOL = 'extension-definition--'+str(uuid.uuid5(uuid.uuid5(uuid.NAMESPACE_URL,'https://example.org/oeki/darksword-2026-12-25'),'extension-definition:oeki-infrastructure-evolution'))

def validate(path, kind):
    b = json.load(open(path))
    errs=[]; warns=[]
    objs = b.get('objects', [])
    ids = [o.get('id') for o in objs]
    if len(ids) != len(set(ids)): errs.append('duplicate IDs')
    allids = set(ids)
    for o in objs:
        t=o.get('type'); oid=o.get('id','')
        if not t or not oid.startswith(t+'--'): errs.append(f'id/type mismatch {oid}')
        for r in o.get('object_marking_refs', []):
            if r not in allids and r not in TLP_IDS: errs.append(f'marking ref unresolved {oid}->{r}')
        if t=='relationship':
            for k in ('source_ref','target_ref'):
                if o.get(k) not in allids: errs.append(f'SRO ref unresolved {oid}.{k}={o.get(k)}')
            if 'confidence' not in o: errs.append(f'SRO no confidence {oid}')
        if t=='indicator':
            try:
                res=run_validator(o['pattern'])
                if res: errs.append(f'pattern invalid {oid}: {res}')
            except Exception as e: errs.append(f'pattern error {oid}: {e}')
        if t=='infrastructure':
            for f in ['name','infrastructure_types','first_seen','last_seen','kill_chain_phases','confidence','spec_version']:
                if o.get(f) in (None, [], ''): errs.append(f'infra missing {f} {oid}')
        if t=='marking-definition':
            if o.get('id') not in TLP_IDS: errs.append(f'non-official TLP id {oid}')
            ex=o.get('extensions',{}).get(EXT_ID,{})
            if ex.get('extension_type')!='property-extension' or ex.get('tlp_2_0') not in ('clear','green','amber','amber+strict','red'): errs.append(f'bad TLP 2.0 shape {oid}')
        if t=='report':
            for r in o.get('object_refs',[]):
                if r not in allids: errs.append(f'report ref unresolved {oid}->{r}')
    # infra evolution extension schema
    for o in objs:
        if o.get('type')=='infrastructure' and kind=='main':
            ex=o.get('extensions',{}).get(EVOL)
            if not ex: errs.append(f'missing evolution ext {o["id"]}'); continue
            try: jsonschema.validate(ex, SCHEMA)
            except Exception as e: errs.append(f'evolution schema {o["id"]}: {str(e).splitlines()[0]}')
    # stix2 parse all non-marking objects
    for o in objs:
        if o.get('type')=='marking-definition': continue
        try: stix2.parse(o, allow_custom=True)
        except Exception as e: errs.append(f'stix2 parse {o.get("id")}: {str(e)[:100]}')
    if kind=='candidates':
        bad=[o['id'] for o in objs if o.get('type')=='relationship' and o.get('relationship_type') in ('uses','attributed-to','indicates')]
        if bad: errs.append(f'candidate bundle has attribution links: {bad[:5]}')
        for o in objs:
            if o.get('type')=='infrastructure' and not o.get('x_excluded_from_main_graph'): errs.append(f'candidate infra missing exclusion flag {o["id"]}')
    tc=Counter(o['type'] for o in objs)
    return {'file': str(path.relative_to(ROOT)), 'ok': not errs, 'errors': errs, 'warnings': warns, 'objects': len(objs), 'type_counts': dict(tc), 'indicator_categories': dict(Counter(o.get('x_blocklist_category') for o in objs if o.get('type')=='indicator'))}

results = [validate(MAIN,'main'), validate(CAND,'candidates')]
out = {'validated_utc': '2026-12-25T16:30:00.000Z', 'results': results, 'all_ok': all(r['ok'] for r in results)}
(ROOT/'3'/'stix'/'validation-report.json').write_text(json.dumps(out, indent=1))
print(json.dumps(out, indent=1))
if not out['all_ok']: sys.exit(1)