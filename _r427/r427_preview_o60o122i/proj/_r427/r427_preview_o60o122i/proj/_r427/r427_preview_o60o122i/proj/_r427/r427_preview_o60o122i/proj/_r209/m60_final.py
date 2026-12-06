# -*- coding: utf-8 -*-
"""R209-s10c: vtable 真边界（[COL][N slots] 严格 N 检测）+ 模板族普查 + free/alloc 身份 + 引用计数"""
import sys,struct,json,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
RAW=P.RAW; TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RD=(P.B['.rdata']['lo'],P.B['.rdata']['hi_file']); DA=(P.B['.data']['lo'],P.B['.data']['hi_file'])
def inr(v,r): return r[0]<=v<r[1]
def tdname(td):
    if not td or not (inr(td,RD) or inr(td,DA)): return None
    n=P.cstr(td+8,200)
    return n.decode('latin1') if n and n.startswith(b'.?A') else None
CC={}
def colinfo(col):
    if col in CC: return CC[col]
    r=None
    if col and (inr(col,RD) or inr(col,DA)) and P.dw(col)==0:
        td=P.dw(col+0xc); nm=tdname(td)
        if nm:
            chd=P.dw(col+0x10); ci=None
            if chd and (inr(chd,RD) or inr(chd,DA)):
                n=P.dw(chd+8); pa=P.dw(chd+0xc); b=[]
                if pa and n and 0<n<32 and (inr(pa,RD) or inr(pa,DA)):
                    for i in range(n):
                        e=P.dw(pa+4*i); b.append(tdname(e) if e else None)
                ci={'numBase':n,'bases':b,'pCD':pa}
            r={'col':col,'td':td,'name':nm,'chd':chd,'chdinfo':ci}
    CC[col]=r; return r
# --- 严格边界：从 vfptr 起读 .text 指针，遇非 .text 停下 ---
def vtable(vf):
    sl=[];cur=vf
    while True:
        v=P.dw(cur)
        if v is None: break
        if P.where(v)!='.text': break
        sl.append(v); cur+=4
        if len(sl)>400: break
    return sl
# 枚举：查找 .rdata/.data 中"下一 4 字节处开始即为 vtable"的 COL 槽
vts={}
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        v=struct.unpack_from('<I',RAW,off)[0]
        ci=colinfo(v)
        if ci:
            vf=lo+(off-o0)+4
            if vf not in vts: vts[vf]=ci
res={'n_col':len(vts)}
sl_list={vf:vtable(vf) for vf in vts}
from collections import Counter
res['slotcount_hist']=dict(Counter(len(s) for s in sl_list.values()))
def cls(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or '')
    return m.group(1) if m else None
fam=[int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members']]
FS=set(fam)
res['family_count']=len(fam)
res['family_is_slot0']=sum(1 for vf in vts if sl_list[vf] and sl_list[vf][0] in FS)
cont=[vf for vf in vts if cls(vts[vf]['name'])]
res['container_vtables']=len(cont)
res['container_by_template']=dict(Counter(cls(vts[vf]['name']) for vf in cont))
res['container_slot0_is_family']=sum(1 for vf in cont if sl_list[vf] and sl_list[vf][0] in FS)
res['noncontainer_vtables_with_family_slot0']=[hex(vf) for vf in vts if vf not in cont and sl_list[vf] and sl_list[vf][0] in FS]
res['container_slotcount_hist']=dict(Counter(len(sl_list[vf]) for vf in cont))
# 目标表精确边界
TGT={}
for vf in (0x7e4db8,0x7e4dd8,0x7eabc8,0x7eabe8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8,0x7ea9c4,0x7ea9e4,0x7eaae8):
    ci=vts.get(vf); sl=sl_list.get(vf,[])
    nxt=P.dw(vf+4*len(sl))
    TGT[hex(vf)]={'name':ci and ci['name'],'nslots':len(sl),'slots':[hex(x) for x in sl],
        'col_placed_at':hex(vf-4),'col_value':hex(P.dw(vf-4)) if P.dw(vf-4) else None,
        'next_word':hex(nxt) if nxt else None,
        'next_word_is_col':bool(nxt and colinfo(nxt)),
        'numBase':ci and (ci['chdinfo'] or {}).get('numBase'),
        'bases':ci and (ci['chdinfo'] or {}).get('bases')}
res['targets']=TGT
# free/alloc 身份
def dump(va,n=14):
    o=P.r2o(va);out=[];cur=va
    for _ in range(n):
        g=list(md.disasm(RAW[P.r2o(cur):P.r2o(cur)+15],cur,count=1))
        if not g: break
        i=g[0];out.append('%08x %s %s'%(i.address,i.mnemonic,i.op_str));cur=i.address+i.size
    return out
res['free_7c8b3d']=dump(0x7c8b3d,12)
res['new_7c8e17']=dump(0x7c8e17,12)
# 引用计数（imm32 出现在 .text 中）
def immrefs(t):
    b=struct.pack('<I',t); hits=[]
    o0=P.r2o(TLO);o1=P.r2o(THI-1)+1
    tb=RAW[o0:o1];i=0
    while True:
        i=tb.find(b,i)
        if i<0: break
        hits.append(TLO+i); i+=1
    return hits
res['immrefs']={hex(t):len(immrefs(t)) for t in (0x7e4db8,0x7e4dd8,0x7eac08,0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8)}
res['immrefs_col']={hex(t):len(immrefs(t)) for t in (0x803108,0x803138,0x8031a0,0x803168,0x8031d8,0x803210)}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
