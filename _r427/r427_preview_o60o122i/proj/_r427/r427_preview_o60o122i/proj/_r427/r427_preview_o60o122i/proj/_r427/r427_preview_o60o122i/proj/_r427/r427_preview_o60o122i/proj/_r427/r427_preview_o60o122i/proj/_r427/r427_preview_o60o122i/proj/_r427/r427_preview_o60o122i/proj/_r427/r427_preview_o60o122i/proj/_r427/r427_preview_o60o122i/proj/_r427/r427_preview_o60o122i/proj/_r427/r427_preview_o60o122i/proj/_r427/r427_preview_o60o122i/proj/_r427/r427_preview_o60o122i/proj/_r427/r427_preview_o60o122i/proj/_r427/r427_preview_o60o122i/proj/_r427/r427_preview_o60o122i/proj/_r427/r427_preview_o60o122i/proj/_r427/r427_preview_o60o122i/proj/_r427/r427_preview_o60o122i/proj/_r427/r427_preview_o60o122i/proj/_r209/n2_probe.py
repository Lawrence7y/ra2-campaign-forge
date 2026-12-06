# -*- coding: utf-8 -*-
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
def inr(v,r): return r[0]<=v<r[1]
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def ci(col):
    if col and (inr(col,RD) or inr(col,DA)) and P.dw(col)==0:
        nm=tdn(P.dw(col+0xc))
        if nm: return nm
    return None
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
md=Cs(CS_ARCH_X86,CS_MODE_32)
def bd(va,lim=1200):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in ('ret','retn'): break
    return ins
def fp(va):
    ins=bd(va)
    return (len(ins),ins[-1].address+ins[-1].size-va,tuple(x.op_str for x in ins if x.mnemonic=='ret'))
def tmpl(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '')
    return m.group(1) if m else None
SL=scan(); CONT=[(vf,col,nm) for vf,col,nm in SL if tmpl(nm)]
FAM=set(int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members'])
R={}
# A) slot0 唯一性 + 归属
s0=[(vf,col,nm,vt(vf)[0]) for vf,col,nm in CONT]
R['n_cont']=len(CONT); R['distinct_slot0']=len(set(x[3] for x in s0))
from collections import Counter
share={v:c for v,c in Counter(x[3] for x in s0).items() if c>1}
R['shared_slot0']=len(share)
infam=[x for x in s0 if x[3] in FAM]; notfam=[x for x in s0 if x[3] not in FAM]
R['n_slot0_in_fam']=len(infam); R['n_slot0_not_in_fam']=len(notfam)
R['notfam_by_tmpl']=dict(Counter(tmpl(x[2]) for x in notfam))
R['infam_by_tmpl']=dict(Counter(tmpl(x[2]) for x in infam))
R['notfam_list']=[{'vf':'0x%06x'%x[0],'name':x[2],'tmpl':tmpl(x[2]),'slot0':'0x%06x'%x[3],'shape':fp(x[3])} for x in notfam]
R['fam_members_not_any_container']=sorted('0x%06x'%m for m in FAM-set(x[3] for x in s0))
# B) TypeList 14 张的七槽指纹（对比 VC 基准）
base=fp(0x7e4db8)  # VC of int slot0
baseVC=[fp(v) for v in vt(0x7e4db8)]
TL=[(vf,col,nm) for vf,col,nm in CONT if tmpl(nm)=='TypeList']
R['typelist']=[{'vf':'0x%06x'%vf,'name':nm,'slots':['0x%06x'%v for v in vt(vf)],'fp':[fp(v) for v in vt(vf)]} for vf,col,nm in TL]
# C) 24 非族 slot0 形状聚合
R['notfam_shapes']=dict(Counter(str(x['shape']) for x in R['notfam_list']))
# D) 反控：同体不同表 —— 两个表 slot0 相同才算共用（应为 0）
R['neg_slot0_dupe_pairs']=[['0x%06x'%a[0],'0x%06x'%b[0]] for i,a in enumerate(s0) for b in s0[i+1:] if a[3]==b[3]][:10]
json.dump(R,open('_r209/n2_probe.json','w'),indent=1)
print(json.dumps({k:v for k,v in R.items() if k not in('notfam_list','typelist','neg_slot0_dupe_pairs','notfam_shapes')},indent=1))
print('--- notfam shapes ---'); print(json.dumps(R['notfam_shapes'],indent=1))
print('--- typelist ---')
for t in R['typelist']: print(t['vf'],t['name'],t['slots'],t['fp'])
print('--- notfam full ---')
for x in R['notfam_list']: print(x['vf'],x['tmpl'],x['name'],x['slot0'],x['shape'])
print('--- fam members not in any container table ---',len(R['fam_members_not_any_container']),R['fam_members_not_any_container'])
