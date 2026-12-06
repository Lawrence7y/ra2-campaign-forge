# -*- coding: utf-8 -*-
import sys,struct,re,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
md=Cs(CS_ARCH_X86,CS_MODE_32)
def inr(v,r): return r[0]<=v<r[1]
def bd(va,lim=2000):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def fp(va):
    ins=bd(va); return (len(ins),ins[-1].address+ins[-1].size-va,[x.op_str for x in ins if x.mnemonic=='ret'])
def vt(vf,mx=400):
    s=[];c=vf
    while len(s)<=mx:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,300)
    return n.decode('latin1') if n and n.startswith(b'.?AV') else None
def tname(vf):
    c=P.dw(vf-4); return tdn(P.dw(c+0xc)) if c else None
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
def tmpl(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '')
    return m.group(1) if m else None
SL=scan();CONT=[(vf,col,nm) for vf,col,nm in SL if tmpl(nm)]
FAM=set(int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members'])
NONF=[(vf,col,nm) for vf,col,nm in CONT if vt(vf)[0] not in FAM]
R={'n_nonfam':len(NONF)}
# A) 24 个非族 slot0 是否作为「别的容器表的任一槽」出现
slotmap={}   # va -> [(vf,k)]
for vf,col,nm in CONT:
    for k,s in enumerate(vt(vf)): slotmap.setdefault(s,[]).append((vf,k))
R['nonfam_slot0_in_other_table']=[]
for vf,col,nm in NONF:
    s0=vt(vf)[0]; others=[(hex(a),b) for a,b in slotmap.get(s0,[]) if a!=vf]
    R['nonfam_slot0_in_other_table'].append({'vf':'0x%06x'%vf,'slot0':'0x%06x'%s0,'others':others})
R['n_shared']=sum(1 for x in R['nonfam_slot0_in_other_table'] if x['others'])
# B) 全 409 张表：slot0 是否出现在任何其它表（含所有 AV 表，不只容器表）
allmap={}
for vf,col,nm in SL:
    for k,s in enumerate(vt(vf)): allmap.setdefault(s,[]).append((vf,k))
dupe=[(s,[(hex(a),b) for a,b in v]) for s,v in allmap.items() if len(v)>1]
R['n_dupe_slots_in_all_1216']=len(dupe)
R['dupe_sample']=[(hex(s),v) for s,v in dupe[:10]]
# C) 3 个非容器族成员归属
R['fam3']=[]
for m in [0x40cc20,0x49fce0,0x4aeb50]:
    owners=[(hex(a),b,tname(a)) for a,b in allmap.get(m,[])]
    R['fam3'].append({'va':'0x%06x'%m,'fp':fp(m),'owners_in_AV':owners})
# D) 三张非容器表核对
for t in (0x7e18fc,0x7e5c54,0x7e6060):
    R['tbl_%06x'%t]={'name':tname(t),'nslots':len(vt(t)),'slots':['0x%06x'%x for x in vt(t)],'fp':[fp(x) for x in vt(t)]}
json.dump(R,open('_r209/n5_share.json','w'),indent=1)
print('nonfam=%d shared=%d'%(R['n_nonfam'],R['n_shared']))
for x in R['nonfam_slot0_in_other_table']: print(' ',x['vf'],x['slot0'],'others',x['others'])
print('dupe slots in 1216 AV:',R['n_dupe_slots_in_all_1216'],R['dupe_sample'])
print('fam3:',json.dumps(R['fam3'],indent=1))
for k in ('tbl_7e18fc','tbl_7e5c54','tbl_7e6060'): print(k,json.dumps(R[k]))
