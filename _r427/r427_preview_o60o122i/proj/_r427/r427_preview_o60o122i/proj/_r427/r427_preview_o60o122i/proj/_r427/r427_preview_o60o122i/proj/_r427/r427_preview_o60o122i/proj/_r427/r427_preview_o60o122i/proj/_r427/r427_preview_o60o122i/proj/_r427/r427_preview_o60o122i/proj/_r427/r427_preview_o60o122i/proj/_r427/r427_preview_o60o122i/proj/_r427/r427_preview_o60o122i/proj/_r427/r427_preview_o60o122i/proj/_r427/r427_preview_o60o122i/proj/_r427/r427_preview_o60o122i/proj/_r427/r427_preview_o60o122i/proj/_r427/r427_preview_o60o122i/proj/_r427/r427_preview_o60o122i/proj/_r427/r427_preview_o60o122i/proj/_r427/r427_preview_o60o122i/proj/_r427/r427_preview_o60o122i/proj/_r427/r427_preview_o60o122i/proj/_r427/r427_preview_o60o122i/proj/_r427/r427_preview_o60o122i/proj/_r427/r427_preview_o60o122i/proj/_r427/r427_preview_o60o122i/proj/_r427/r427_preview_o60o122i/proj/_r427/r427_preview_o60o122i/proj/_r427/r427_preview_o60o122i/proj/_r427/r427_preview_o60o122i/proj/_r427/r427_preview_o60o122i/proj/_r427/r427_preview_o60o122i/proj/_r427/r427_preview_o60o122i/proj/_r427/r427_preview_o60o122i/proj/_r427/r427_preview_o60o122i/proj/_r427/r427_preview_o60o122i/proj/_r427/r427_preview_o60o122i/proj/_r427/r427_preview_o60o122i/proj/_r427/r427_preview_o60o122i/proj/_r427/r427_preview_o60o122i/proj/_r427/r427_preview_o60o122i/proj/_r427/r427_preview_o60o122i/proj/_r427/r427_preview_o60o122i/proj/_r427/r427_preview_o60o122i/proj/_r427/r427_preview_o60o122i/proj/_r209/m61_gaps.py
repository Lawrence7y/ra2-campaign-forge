# -*- coding: utf-8 -*-
"""R209-s10d: 24 张容器表 slot0 不入族的成因 + CHD 基类数组原始字节 + slot4 的 +0x18 写"""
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
        if nm: r={'col':col,'td':td,'name':nm,'chd':P.dw(col+0x10)}
    CC[col]=r; return r
def vtable(vf):
    sl=[];cur=vf
    while len(sl)<=400:
        v=P.dw(cur)
        if v is None or P.where(v)!='.text': break
        sl.append(v);cur+=4
    return sl
vts={}
for lo,hi in (RD,DA):
    o0=P.r2o(lo);o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        ci=colinfo(struct.unpack_from('<I',RAW,off)[0])
        if ci:
            vf=lo+(off-o0)+4
            if vf not in vts: vts[vf]=ci
def cls(nm):
    m=re.match(r'\.\?AV\?\$(TypeList|VectorClass|DynamicVectorClass)@',nm or ''); return m.group(1) if m else None
fam=set(int(x,16) for x in json.load(open('_r209/m57.json'))['family']['members'])
res={}
# --- 24 张容器表 slot0 不在族 ---
def body(va,lim=200):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0];ins.append(i);cur=i.address+i.size
        if i.mnemonic in('ret','retn'): break
    return ins
odd=[]
for vf,ci in sorted(vts.items()):
    if not cls(ci['name']): continue
    sl=vtable(vf)
    if sl and sl[0] not in fam:
        ins=body(sl[0])
        odd.append({'vf':hex(vf),'name':ci['name'],'tmpl':cls(ci['name']),'slot0':hex(sl[0]),
                    'n_ins':len(ins),'span':ins[-1].address+ins[-1].size-sl[0] if ins else 0,
                    'rets':[(hex(i.address),i.op_str) for i in ins if i.mnemonic=='ret'],
                    'first6':['%s %s'%(i.mnemonic,i.op_str) for i in ins[:6]]})
res['odd_container_vtables']=odd
res['odd_tmpl_count']={}
for o in odd: res['odd_tmpl_count'][o['tmpl']]=res['odd_tmpl_count'].get(o['tmpl'],0)+1
# 这些 slot0 是否也出现在别的容器表里
allslots={}
for vf,ci in vts.items():
    for v in vtable(vf): allslots[v]=allslots.get(v,0)+1
res['odd_slot0_uses']={o['slot0']:allslots.get(int(o['slot0'],16),0) for o in odd}
# --- 3 张非容器表 ---
res['noncontainer']={}
for vf in (0x7e18fc,0x7e5c54,0x7e6060):
    ci=vts.get(vf); sl=vtable(vf)
    res['noncontainer'][hex(vf)]={'name':ci and ci['name'],'nslots':len(sl),'slot0':hex(sl[0]) if sl else None}
# --- CHD 原始字节 ---
res['chd_raw']={}
for vt in (0x7e4db8,0x7e4dd8,0x7eac28):
    col=P.dw(vt-4); chd=P.dw(col+0x10)
    o=P.r2o(chd)
    d=RAW[o:o+0x20]
    res['chd_raw'][hex(vt)]={'col':hex(col),'chd':hex(chd),'hex':d.hex(),
        'words':[hex(x) for x in struct.unpack_from('<8I',RAW,o)],
        'sig':P.dw(chd),'attr':P.dw(chd+4),'numBase':P.dw(chd+8),'pCD':hex(P.dw(chd+0xc))}
    pa=P.dw(chd+0xc)
    if pa and (inr(pa,RD) or inr(pa,DA)):
        n=P.dw(chd+8) or 0
        arr=[]
        for i in range(min(n,6)):
            e=P.dw(pa+4*i); arr.append({'elem':hex(e) if e else None,'name':tdname(e) if e else None,
                                         'rawhex':RAW[P.r2o(e):P.r2o(e)+0x14].hex() if e and P.r2o(e) else None})
        res['chd_raw'][hex(vt)]['bases']=arr
# --- slot4 是否写 +0x18 ---
res['slot4_18']={}
for vt in (0x7eac28,0x7eac48,0x7eac68,0x7eac88,0x7eaca8,0x7eacc8):
    sl=vtable(vt); s4=sl[4]
    ins=body(s4,lim=300)
    res['slot4_18'][hex(vt)]={'slot4':hex(s4),'n':len(ins),'w18':[hex(i.address) for i in ins if '0x18]' in i.op_str and i.mnemonic=='mov' and i.op_str.startswith('dword ptr [')],
      'all_disp':sorted(set(re.findall(r'\+ 0x([0-9a-f]+)\]', ' '.join(i.op_str for i in ins))))}
print(json.dumps(res,ensure_ascii=False,indent=1,default=str))
