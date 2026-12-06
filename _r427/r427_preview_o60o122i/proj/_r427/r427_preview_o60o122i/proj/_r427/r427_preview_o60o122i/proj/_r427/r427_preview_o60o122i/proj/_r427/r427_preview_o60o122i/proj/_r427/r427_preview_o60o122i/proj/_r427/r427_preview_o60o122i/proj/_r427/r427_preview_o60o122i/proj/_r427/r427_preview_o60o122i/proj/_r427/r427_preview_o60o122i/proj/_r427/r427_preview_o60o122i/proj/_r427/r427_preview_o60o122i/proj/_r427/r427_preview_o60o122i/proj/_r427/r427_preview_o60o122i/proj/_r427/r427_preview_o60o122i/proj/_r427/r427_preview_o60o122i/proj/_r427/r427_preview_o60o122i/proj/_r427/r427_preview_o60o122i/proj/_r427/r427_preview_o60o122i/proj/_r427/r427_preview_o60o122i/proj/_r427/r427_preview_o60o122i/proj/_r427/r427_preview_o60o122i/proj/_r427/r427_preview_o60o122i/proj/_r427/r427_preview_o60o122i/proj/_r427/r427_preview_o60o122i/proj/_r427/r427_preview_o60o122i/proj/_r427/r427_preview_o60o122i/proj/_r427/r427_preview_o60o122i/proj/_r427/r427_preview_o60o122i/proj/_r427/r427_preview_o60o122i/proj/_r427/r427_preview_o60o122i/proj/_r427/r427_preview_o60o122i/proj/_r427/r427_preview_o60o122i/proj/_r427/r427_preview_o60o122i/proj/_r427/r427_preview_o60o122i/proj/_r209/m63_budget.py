# -*- coding: utf-8 -*-
"""R209-s10f: 容器表 7 槽的分层结构 —— 409 张表按 RTTI 基类深度分成
   TypeList(3 基) / VectorClass(1 基) / DynamicVectorClass(2 基) 三模板，
   验证 7 槽是否与模板无关（同一套 slot0..slot6 语义骨架）。"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
RAW=P.RAW;RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']);DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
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
        if nm: r={'col':col,'td':td,'name':nm,'numBase':P.dw(P.dw(col+0x10)+8) if P.dw(col+0x10) else None}
    CC[col]=r;return r
def vt(vf):
    s=[];c=vf
    while len(s)<=400:
        v=P.dw(c)
        if v is None or P.where(v)!='.text': break
        s.append(v);c+=4
    return s
vts={}
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        c=ci(struct.unpack_from('<I',RAW,off)[0])
        if c:
            vf=lo+(off-o0)+4
            if vf not in vts: vts[vf]=c
def bd(va,lim=250):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
def tmpl(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '');return m.group(1) if m else None
res={'n':len(vts),'tmpl':{},'by_numBase':{}}
cont=[v for v in vts if tmpl(vts[v]['name'])]
res['n_container']=len(cont)
for v in cont:
    res['tmpl'][tmpl(vts[v]['name'])]=res['tmpl'].get(tmpl(vts[v]['name']),0)+1
    nb=vts[v]['numBase']; res['by_numBase'][nb]=res['by_numBase'].get(nb,0)+1
# 7 槽指纹：每张容器表 (n_ins, span, ret-op) 七元组
fp={}
for v in cont:
    sl=vt(v); row=[]
    for s in sl:
        ins=bd(s); row.append((len(ins),ins[-1].address+ins[-1].size-s if ins else 0,[i.op_str for i in ins if i.mnemonic=='ret']))
    key=json.dumps(row)
    fp.setdefault(key,[]).append(v)
res['n_distinct_7slot_fingerprints']=len(fp)
res['top_fingerprints']=sorted([{'n':len(v),'sample':hex(v[0])} for v in fp.values()],key=lambda x:-x['n'])[:12]
# VectorClass<int> 与 VectorClass<PAVInfantryTypeClass*> 的 7 槽是否逐槽同构
def sig(v):
    sl=vt(v);return [(len(bd(s)),bd(s)[-1].address+bd(s)[-1].size-s,tuple(i.op_str for i in bd(s) if i.mnemonic=='ret')) for s in sl]
res['cmp_7slot']={hex(v):sig(v) for v in (0x7e4db8,0x7eac28,0x7eac48,0x7eac68)}
# 族 388 成员的 VF 归属表输出（供落盘）
fam=set(int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members'])
res['family_owner']={hex(k):{'vf':hex(v),'name':vts[v]['name']} for k in fam for v in vts if vt(v) and vt(v)[0]==k}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
