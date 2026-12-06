# -*- coding: utf-8 -*-
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']); DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def scan():
    out=[]
    for lo,hi in (RD,DA):
        o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        for off in range(o0,o1-3,4):
            v=struct.unpack_from('<I',RAW,off)[0]
            if not v or not (inr(v,RD) or inr(v,DA)) or P.dw(v)!=0: continue
            nm=tdn(P.dw(v+0xc))
            if not nm: continue
            out.append((lo+(off-o0)+4,v,nm))
    return out
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def tmpl(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '')
    return m.group(1) if m else None
SL=scan()
cont=[(vf,col,nm,tmpl(nm)) for vf,col,nm in SL if tmpl(nm)]
print('AV_COLs=%d  container_tables=%d'%(len(SL),len(cont)))
from collections import Counter,defaultdict
print('tmpl_dist=%s'%dict(Counter(t for _,_,_,t in cont)))
slotn=Counter(); zero=0
g=defaultdict(list)
for vf,col,nm,t in cont:
    s=vt(vf)
    slotn[len(s)]+=1
    if not s: zero+=1; continue
    g[s[0]].append((vf,col,nm,t,len(s)))
print('slotcount_dist=%s  (zero=%d)'%(dict(slotn),zero))
print('distinct_slot0=%d'%len(g))
multi={k:v for k,v in g.items() if len(v)>1}
print('shared_slot0_groups=%d  tables_in_shared=%d'%(len(multi),sum(len(v) for v in multi.values())))
for k in sorted(multi):
    v=multi[k]
    print('  slot0=0x%06x n=%d :: %s'%(k,len(v),' | '.join('%s@0x%06x(%s,slots=%d)'%(t,vf,nm[5:60],ns) for vf,col,nm,t,ns in v)))
json.dump({'n_av':len(SL),'n_cont':len(cont),'multi':{('%06x'%k):[{'vf':'%06x'%vf,'name':nm,'tmpl':t,'slots':ns} for vf,col,nm,t,ns in v] for k,v in multi.items()}},open('_r209/n1_recon.json','w'),indent=1)
