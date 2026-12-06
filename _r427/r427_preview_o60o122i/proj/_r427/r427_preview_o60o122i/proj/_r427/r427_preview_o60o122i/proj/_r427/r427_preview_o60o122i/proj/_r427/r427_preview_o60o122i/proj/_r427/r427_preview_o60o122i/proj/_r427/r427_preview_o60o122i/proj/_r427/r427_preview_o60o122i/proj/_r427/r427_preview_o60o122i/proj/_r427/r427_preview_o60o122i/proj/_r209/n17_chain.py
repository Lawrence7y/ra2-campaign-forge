# -*- coding: utf-8 -*-
"""三模板七槽「同址/异址」全表判定：VC(200) / DVC(195) / TL(14) 逐表比对同元素类型对偶表。
   并单独给出 TL(int) vs VC(int) 的逐槽差异（复核审计 #647 A6）。"""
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
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@(.*)$',nm or '')
    return (m.group(1),m.group(2)) if m else (None,None)
SL=scan()
T={}
for vf,col,nm in SL:
    t,e=tmpl(nm)
    if t: T[(t,e)]=(vf,nm,vt(vf))
from collections import Counter,defaultdict
R={'n':len(T),'by_tmpl':dict(Counter(k[0] for k in T))}
# 每个元素类型的三元组
elems=set(e for t,e in T)
R['n_elem']=len(elems)
R['per_elem']={}
for e in sorted(elems):
    row={'elem':e[:60]}
    for t in ('VectorClass','DynamicVectorClass','TypeList'):
        if (t,e) in T:
            vf,nm,s=T[(t,e)]; row[t]={'vf':'0x%06x'%vf,'slots':['0x%06x'%x for x in s]}
    tt=[t for t in ('VectorClass','DynamicVectorClass','TypeList') if t in row]
    if len(tt)>1:
        a=row[tt[0]]['slots'];b=row[tt[1]]['slots']
        row['pair']=tt
        row['slot_eq']=[a[k]==b[k] for k in range(7)]
        row['n_eq']=sum(row['slot_eq'])
    R['per_elem']['%s|%s'%(e[:24],len(row))]=row
# 汇总：VC↔DVC 对、DVC↔TL 对、VC↔TL 对的逐槽同址统计
def cmp(t1,t2):
    agg=[0]*7;n=0;detail=[]
    for e in elems:
        if (t1,e) in T and (t2,e) in T:
            n+=1;a=T[(t1,e)][2];b=T[(t2,e)][2]
            eq=[a[k]==b[k] for k in range(7)]
            for k in range(7): agg[k]+=1 if eq[k] else 0
            detail.append({'elem':e[:40],'a':'0x%06x'%T[(t1,e)][0],'b':'0x%06x'%T[(t2,e)][0],'eq':eq})
    return {'n_pairs':n,'eq_per_slot':agg,'detail':detail}
R['VC_DVC']=cmp('VectorClass','DynamicVectorClass')
R['DVC_TL']=cmp('DynamicVectorClass','TypeList')
R['VC_TL']=cmp('VectorClass','TypeList')
# 逐槽全表 distinct 地址数
R['distinct_per_slot']={}
for k in range(7):
    addrs=[T[key][2][k] for key in T if len(T[key][2])>k]
    R['distinct_per_slot'][k]={'n_tables':len(addrs),'n_distinct':len(set(addrs)),
      'by_tmpl':{t:len(set(T[key][2][k] for key in T if key[0]==t)) for t in ('VectorClass','DynamicVectorClass','TypeList')}}
json.dump(R,open('_r209/n17_chain.json','w'),indent=1)
print('tables',R['n'],R['by_tmpl'],'elems',R['n_elem'])
for nm in ('VC_DVC','DVC_TL','VC_TL'):
    d=R[nm];print(nm,'pairs',d['n_pairs'],'eq_per_slot',d['eq_per_slot'])
print('distinct_per_slot:')
for k in range(7): print(' ',k,R['distinct_per_slot'][k])
