#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Render the attributed O.E.KI infrastructure graph from the STIX bundle."""
import json, subprocess, csv
from pathlib import Path
HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
B = json.load(open(ROOT/'3'/'stix'/'oeki-infrastructure-bundle-2026-12-25.json'))
OBJ = {o['id']: o for o in B['objects']}

SHORT = {
 'actor:oeki':'O.E.KI actor\n(tracking label, unattributed)',
 'campaign:oeki':'O.E.KI campaign\n(49646-video chain)',
 'intrusion:oeki':'O.E.KI operation cluster\n(intrusion set)',
}
# map model keys via aliases/names by known STIX IDs? resolve from deterministic ids by name match below
def by_key(key):
    import uuid
    NS = uuid.uuid5(uuid.NAMESPACE_URL, 'https://example.org/oeki/darksword-2026-12-25')
    return 'infrastructure--'+str(uuid.uuid5(NS,'infrastructure:'+key))

LAYERS = {
 'threat': 'Threat actor / campaign',
 'cluster': 'Clusters',
 'lure': 'Lure & injection layer',
 'delivery': 'Redirect & delivery layer',
 'c2': 'C2 & operator console',
 'backend': 'Shell-company & backend layer',
 'malware': 'Malware',
 'indicator': 'Atomic indicators (selected)',
}
LABEL = {
 'cluster-all':'O.E.KI Campaign Infrastructure\n(cluster)',
 'cluster-lure':'Lure & Injection Cluster',
 'cluster-delivery':'Delivery Cluster\n(channel O.E.KI)',
 'cluster-c2':'C2 Cluster\n(DarkSword + admin)',
 'cluster-shell':'Shell & Backend Cluster',
 'gepvh':'gepvh.com\n(49646 lure / Telegram)',
 '99vv89':'99vv89.com\n(injected adult site)',
 '99vv82':'99vv82.com\n(injected adult site)',
 'qyul30':'qyul30.com\n(injected adult site)',
 '99jj16':'99jj16.com\n(injected adult site)',
 'qyl0016':'qyl0016.com\n(injected adult site)',
 '99re':'99re.me\n(injected adult site)',
 'zgg77':'zgg77.com\n(injected adult site)',
 'del-tf':'tf.dzhkfz.cn\n(O.E.KI delivery)',
 'del-ttfs':'ttfs.wtyubz.top\n(O.E.KI delivery, default)',
 'shell-dzhkfz':'dzhkfz.cn\n(shell / delivery parent)',
 'shell-wtyubz':'wtyubz.top\n(reactivated shell)',
 'c2-domains':'37ole7no82xtgse.icu\n+ ryh0o60i5lem3xs.icu',
 'c2-ip':'3.0.239.81\n(AWS SG C2 IP)',
 'c2-kjd':'kjd-ptd.com\n(probable C2 mgmt)',
 'c2-admin':'asfdgf.kjd-ptd.com\n(/adm operator console)',
 'c2-54':'54.254.139.54\n(historical C2 IP)',
 'shell-hsykfz':'hsykfz.cn\n(shell / backends)',
 'shell-shebvb':'shebvb.cn\n(shell / backends)',
 'shell-zxcmnbd':'zxcmnbd.top\n(shell)',
 'shell-wewrt':'wewrt.top\n(shell / sqcdn)',
 'shell-ajhsftee':'ajhsftee.top\n(shell)',
 'shell-sddfgth':'sddfgth.top\n(expired/parked)',
 'be-hsykfz-main':'119.13.90.233\n(hsykfz admin-main/back-main)',
 'be-hsykfz-sha':'94.74.105.12\n(hsykfz -sh-a / MinIO)',
 'be-shebvb-main':'119.13.125.119\n(shebvb admin-main/back-main)',
 'be-shebvb-sha':'94.74.125.84\n(shebvb -sh-a / MinIO)',
 'be-sgx':'18.162.152.59 / sgx\n(shared AWS host)',
 'be-ajhsftee-95':'95.40.1.80\n(beian.ajhsftee.top)',
 'be-sqcdn':'sqcdn.wewrt.top\n(CDN edge/default)',
}

# resolve IDs
def sid(typ, key):
    import uuid
    NS = uuid.uuid5(uuid.NAMESPACE_URL, 'https://example.org/oeki/darksword-2026-12-25')
    return f"{typ}--{uuid.uuid5(NS, typ+':'+key)}"
ID_BY_KEY = {}
for k in LABEL:
    ID_BY_KEY[k] = sid('infrastructure', k)
for key, typ, label in [('actor:oeki','threat-actor','O.E.KI actor\n(tracking label, unattributed)'),('campaign:oeki','campaign','O.E.KI campaign\n(49646-video chain)'),('intrusion:oeki','intrusion-set','O.E.KI operation cluster\n(intrusion set)')]:
    ID_BY_KEY[key] = sid(typ, key.replace(':','')) if False else None
# find actor/campaign/intrusion IDs by type
for o in B['objects']:
    if o['type']=='threat-actor': ID_BY_KEY['actor:oeki']=o['id']
    if o['type']=='campaign': ID_BY_KEY['campaign:oeki']=o['id']
    if o['type']=='intrusion-set': ID_BY_KEY['intrusion:oeki']=o['id']
    if o['type']=='malware': ID_BY_KEY['mal:'+o['id']]=o['id']

# selected indicator keys
IND_SEL = ['ind-c2-37ole','ind-c2-admin','ind-ip-c2','ind-cert-c2','ind-gepvh','ind-ttfs-weifile','ind-file-peworker-cur','ind-file-weifile-cur','ind-email-477454251','ind-ip-hsykfz-sha','ind-sddfgth','ind-99re']
for k in IND_SEL: ID_BY_KEY['ind:'+k] = sid('indicator', k)

# layer of nodes
LAYER = {}
for k in ['actor:oeki','campaign:oeki','intrusion:oeki']: LAYER[ID_BY_KEY[k]]='threat'
for k in ['cluster-all','cluster-lure','cluster-delivery','cluster-c2','cluster-shell']: LAYER[ID_BY_KEY[k]]='cluster'
for k in ['gepvh','99vv89','99vv82','qyul30','99jj16','qyl0016','99re','zgg77']: LAYER[ID_BY_KEY[k]]='lure'
for k in ['del-tf','del-ttfs','shell-dzhkfz','shell-wtyubz']: LAYER[ID_BY_KEY[k]]='delivery'
for k in ['c2-domains','c2-ip','c2-kjd','c2-admin','c2-54']: LAYER[ID_BY_KEY[k]]='c2'
for k in ['shell-hsykfz','shell-shebvb','shell-zxcmnbd','shell-wewrt','shell-ajhsftee','shell-sddfgth','be-hsykfz-main','be-hsykfz-sha','be-shebvb-main','be-shebvb-sha','be-sgx','be-ajhsftee-95','be-sqcdn']: LAYER[ID_BY_KEY[k]]='backend'
MAL_KEYS = [o['id'] for o in B['objects'] if o['type']=='malware']
for m in MAL_KEYS: LAYER[m]='malware'
for k in IND_SEL: LAYER[ID_BY_KEY['ind:'+k]]='indicator'

LABELS = {}
for k,v in LABEL.items(): LABELS[ID_BY_KEY[k]] = v
for k in ['actor:oeki','campaign:oeki','intrusion:oeki']: LABELS[ID_BY_KEY[k]] = SHORT[k]
for m in MAL_KEYS:
    nm = OBJ[m]['name']
    LABELS[m] = ('DarkSword iOS18 chain\n(weifile/next-chain)' if 'DarkSword' in nm else ('pe_worker.js C2 agent\n(1.0.56)' if 'pe_worker' in nm else 'iOS<18 Coruna-style\npackage (index+13 modules)'))
for k in IND_SEL:
    o = OBJ[ID_BY_KEY['ind:'+k]]
    LABELS[ID_BY_KEY['ind:'+k]] = 'IND: '+o['name'][:46] + ('\n['+o.get('x_blocklist_category','')+']')

# selected edges
edges = []
def add_edge(o):
    s=o['source_ref']; t=o['target_ref']; rt=o['relationship_type']; c=o.get('confidence',0)
    if s in LAYER and t in LAYER:
        # skip self/duplicate; keep selected edge types
        if rt in ('attributed-to','consists-of','communicates-with','controls','delivers','uses','indicates'):
            if rt=='uses' and s in (ID_BY_KEY['campaign:oeki'], ID_BY_KEY['actor:oeki'], ID_BY_KEY['intrusion:oeki']):
                # keep only uses to clusters or malware
                if t in LAYER and LAYER[t] in ('cluster','malware'):
                    edges.append(o)
            elif rt=='delivers':
                if s in [ID_BY_KEY[k] for k in ('cluster-lure','cluster-delivery','del-tf','del-ttfs','gepvh')]:
                    edges.append(o)
            elif rt=='indicates':
                edges.append(o)
            elif rt=='consists-of':
                if LAYER[s] in ('cluster',) and LAYER[t] in ('cluster','lure','delivery','c2','backend'):
                    edges.append(o)
            else:
                edges.append(o)
for o in B['objects']:
    if o['type']=='relationship': add_edge(o)
# dedupe
seen=set(); E=[]
for o in edges:
    k=(o['source_ref'],o['target_ref'],o['relationship_type'])
    if k in seen: continue
    seen.add(k); E.append(o)

# write edge table CSV
def nm(i):
    o=OBJ.get(i,{})
    return LABELS.get(i, o.get('name') or o.get('value') or i)
with open(ROOT/'3'/'infrastructure-graph-edges.csv','w',newline='') as f:
    w=csv.writer(f)
    w.writerow(['relationship_id','relationship_type','source_id','source_name','target_id','target_name','confidence','admiralty','evidence_grade','description','evidence_refs'])
    for o in E:
        w.writerow([o['id'],o['relationship_type'],o['source_ref'],nm(o['source_ref']).replace('\n',' '),o['target_ref'],nm(o['target_ref']).replace('\n',' '),o.get('confidence',''),o.get('x_admiralty',''),o.get('x_evidence_grade',''),o.get('description',''),'; '.join(o.get('x_evidence_refs',[]))])

# Graphviz DOT layered
colors = {'threat':'#f3e8ff','cluster':'#e0e7ff','lure':'#fee2e2','delivery':'#fef3c7','c2':'#dbeafe','backend':'#dcfce7','malware':'#fce7f3','indicator':'#f1f5f9'}
lines = ['digraph OekiInfra {','  graph [rankdir=LR, fontname="Helvetica", fontsize=12, labelloc="t", label="O.E.KI / 0/49646-video.html attributed infrastructure graph (2026-12-25) — edge labels: relationship (confidence)\nTLP:AMBER; solid = consists-of/uses/attributed-to; colors = role layer", compound=true, newrank=true, nodesep=0.35, ranksep=0.7, splines=true];','  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=9, margin="0.08,0.05"];','  edge [fontname="Helvetica", fontsize=7, color="#475569"];']
for layer,name in LAYERS.items():
    lines.append(f'  subgraph cluster_{layer} {{ label="{name}"; style="rounded,filled"; color="#94a3b8"; fillcolor="{colors[layer]}"; fontsize=11;')
    for nid,ly in LAYER.items():
        if ly!=layer: continue
        attrs = f'label="{LABELS.get(nid,nid)}", fillcolor="{colors[layer]}"'
        if layer=='indicator': attrs += ', shape=note, fontsize=8'
        if nid in [ID_BY_KEY[k] for k in ('99vv89','99vv82','qyul30','99jj16','qyl0016','99re','zgg77')]: attrs += ', style="rounded,filled,dashed"'
        lines.append(f'    "{nid}" [{attrs}];')
    lines.append('  }')
for o in E:
    s=o['source_ref']; t=o['target_ref']; rt=o['relationship_type']; c=o.get('confidence',0)
    col = {'attributed-to':'#7c3aed','uses':'#2563eb','consists-of':'#64748b','communicates-with':'#dc2626','controls':'#d97706','delivers':'#be185d','indicates':'#059669'}.get(rt,'#475569')
    style = 'dashed' if rt in ('indicates',) else 'solid'
    lines.append(f'  "{s}" -> "{t}" [label="{rt} ({c})", color="{col}", fontcolor="{col}", style="{style}"];')
lines.append('}')
dot = '\n'.join(lines)
(ROOT/'3'/'infrastructure-graph.dot').write_text(dot)
subprocess.run(['dot','-Tsvg',str(ROOT/'3'/'infrastructure-graph.dot'),'-o',str(ROOT/'3'/'infrastructure-graph.svg')], check=True)
subprocess.run(['dot','-Tpng','-Gdpi=120',str(ROOT/'3'/'infrastructure-graph.dot'),'-o',str(ROOT/'3'/'infrastructure-graph.png')], check=True)

# Mermaid simplified (same nodes/edges but no subgraph cluster; use subgraphs)
m = ['flowchart LR']
for layer,name in LAYERS.items():
    m.append(f'  subgraph {layer}["{name}"]')
    for nid,ly in LAYER.items():
        if ly!=layer: continue
        lab = LABELS.get(nid,nid).replace('\n','<br/>')
        m.append(f'    {nid.replace("-","_")}("{lab}")')
    m.append('  end')
for o in E:
    s=o['source_ref'].replace('-','_'); t=o['target_ref'].replace('-','_')
    rt=o['relationship_type']; c=o.get('confidence',0)
    arrow = {'communicates-with':'-.->','indicates':'==>','controls':'-->','delivers':'-->','uses':'-->','consists-of':'---','attributed-to':'-.->'}.get(rt,'-->')
    m.append(f'  {s} {arrow}|{rt} ({c})| {t}')
(ROOT/'3'/'infrastructure-graph.mmd').write_text('\n'.join(m)+'\n')
print('graph nodes', len(LAYER), 'edges', len(E))