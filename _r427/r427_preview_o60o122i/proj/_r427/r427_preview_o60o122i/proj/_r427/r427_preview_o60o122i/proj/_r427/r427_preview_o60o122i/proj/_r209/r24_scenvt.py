# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
names={}
for s in P.SECS:
    if s['name'] not in ('.rdata','.data'): continue
    raw=P.RAW[s['rawptr']:s['rawptr']+s['rawsize']]; i=0
    while True:
        j=raw.find(b'.?A',i)
        if j<0: break
        e=raw.find(b'\0',j,min(len(raw),j+200))
        if e<0: i=j+2; continue
        t=raw[j:e]
        if t.endswith(b'@@') and len(t)>10:
            names[s['lo']+j-8]=t.decode('latin1'); i=e+1
        else: i=j+2
cand={k:v for k,v in names.items() if v.endswith('@@') and ('Scenario' in v or v.startswith('.?AVGameClass') or v.startswith('.?AVLogicClass'))}
for k,v in sorted(cand.items()): print('td 0x%x %s'%(k,v))
# find cols pointing to these tds
def find_refs(target):
    out=[]
    t=struct.pack('<I',target)
    for s in P.SECS:
        if s['name'] not in ('.rdata','.data'): continue
        raw=P.RAW[s['rawptr']:s['rawptr']+s['rawsize']]
        st=0
        while True:
            j=raw.find(t,st)
            if j<0: break
            out.append(s['lo']+j); st=j+1
    return out
for k,v in sorted(cand.items()):
    refs=find_refs(k)
    print('%s refs=%s'%(v,[hex(r) for r in refs[:10]]))
