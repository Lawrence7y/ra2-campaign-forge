# -*- coding: utf-8 -*-
import sys,json,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
md=Cs(CS_ARCH_X86,CS_MODE_32)
def inr(v,r): return r[0]<=v<r[1]
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def numbase(vf):
    c=P.dw(vf-4)
    if not c: return None
    cd=P.dw(c+0x10)
    if not cd: return None
    return P.dw(cd+8)
def scan():
    out=[]
    for lo,hi in (RD,DA):
        o0=P.r2o(lo);o1=P.r2o(hi-1)+1
        for off in range(o0,o1-3,4):
            v=struct.unpack_from('<I',RAW,off)[0]
            if not v or not (inr(v,RD) or inr(v,DA)) or P.dw(v)!=0: continue
            nm=tdn(P.dw(v+0xc))
            if nm: out.append((lo+(off-o0)+4,v,nm))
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
SL=scan();CONT=[(vf,col,nm) for vf,col,nm in SL if tmpl(nm)]
from collections import Counter
R={}
R['num_base_containers']=dict(Counter('%s:%s'%(tmpl(nm),numbase(vf)) for vf,col,nm in CONT))
R['noncont3']=[{'vf':'0x%06x'%t,'name':next((nm for vf,c,nm in SL if vf==t),None),'numBase':numbase(t),'nslots':len(vt(t))} for t in (0x7e18fc,0x7e5c54,0x7e6060)]
# 容器表 numBase 与模板一一对应？
R['mismatch']=[{'vf':'0x%06x'%vf,'tmpl':tmpl(nm),'numBase':numbase(vf)} for vf,col,nm in CONT if numbase(vf)!={'VectorClass':1,'DynamicVectorClass':2,'TypeList':3}.get(tmpl(nm))]
R['n_mismatch']=len(R['mismatch'])
json.dump(R,open('_r209/n16_num.json','w'),indent=1)
print(json.dumps(R,indent=1)[:1800])
