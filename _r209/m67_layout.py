# -*- coding: utf-8 -*-
"""R209-s10j: 32 字节步长证据 —— COL[-1]+7槽=32B，容器表在 .rdata 连续排布"""
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
def tdn(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,200); return n.decode('latin1') if n and n.startswith(b'.?A') else None
CC={}
def ci(col):
    if col in CC: return CC[col]
    r=None
    if col and (inr(col,RD) or inr(col,DA)) and P.dw(col)==0:
        td=P.dw(col+0xc); nm=tdn(td)
        if nm: r={'col':col,'td':td,'name':nm}
    CC[col]=r; return r
vts={}
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        c=ci(struct.unpack_from('<I',RAW,off)[0])
        if c:
            vf=lo+(off-o0)+4
            if vf not in vts: vts[vf]=c
def vt(vf):
    s=[];c=vf
    while len(s)<=400:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
res={}
# 1) 六个目标表两两间距
order=[0x7eabc8,0x7eabe8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8]
res['stride']=[{'from':hex(a),'to':hex(b),'delta':b-a,'name':vts[b]['name']} for a,b in zip(order,order[1:])]
# 2) 所有容器表按地址排序，检查 32 字节步长占比
cont=sorted(v for v in vts if any(k in vts[v]['name'] for k in ('?$TypeList@','?$VectorClass@','?$DynamicVectorClass@')))
stride32=sum(1 for a,b in zip(cont,cont[1:]) if b-a==32)
res['container_count']=len(cont)
res['consecutive_pairs']=len(cont)-1
res['stride32_pairs']=stride32
res['stride_hist']={}
for a,b in zip(cont,cont[1:]):
    res['stride_hist'][b-a]=res['stride_hist'].get(b-a,0)+1
# 3) 家族 388 成员 = 409 容器表 slot0 去重 + 3 非容器
fam=set(int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members'])
res['family']=len(fam)
res['container_slot0_in_family']=len([v for v in cont if vt(v) and vt(v)[0] in fam])
res['container_slot0_total_distinct']=len(set(vt(v)[0] for v in cont if vt(v)))
res['noncontainer_tables_using_family']=[hex(v) for v in vts if v not in cont and vt(v) and vt(v)[0] in fam]
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
