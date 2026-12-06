# -*- coding: utf-8 -*-
"""R209-s10: (1) RTTI 链正解(含正确 CHD 偏移) (2) VectorClass/TypeList 全部 vtable 枚举
   (3) 73B 标量删除析构同构族 全 .text 字节级枚举 (4) TypeList<int> slot3/slot5/slot6 体"""
import sys,struct,json,hashlib
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
RAW=P.RAW; TLO,THI=P.B['.text']['lo'],P.B['.text']['hi_file']
RLO,RHI=P.B['.rdata']['lo'],P.B['.rdata']['hi_file']
DLO,DHI=P.B['.data']['lo'],P.B['.data']['hi_file']
OUT={}

def align4(x): return (x+3)&~3
def td_of_col(col):
    if P.dw(col)!=0: return None          # COL.signature 必须为 0
    return P.dw(col+0xc)
def td_name(td):
    if P.where(td)!='.rdata': return None
    return P.cstr(td+8,200)
def td_chd(td):
    nm=td_name(td)
    if nm is None: return None
    off=align4(td+8+len(nm)+1)
    chd=P.dw(off)
    return chd if chd and P.where(chd)=='.rdata' else None
def chd_info(chd):
    n=P.dw(chd+8); pa=P.dw(chd+0xc); out={'sig':P.dw(chd),'attr':P.dw(chd+4),'numBase':n,'pArray':pa,'bases':[]}
    if pa and P.where(pa)=='.rdata' and n and 0<n<24:
        for i in range(n):
            e=P.dw(pa+4*i)
            out['bases'].append(td_name(e) if e else None)
    return out

# ---- 1. 全 .rdata 扫 COL（signature=0 且 +0xc 指向 TD 且 TD+8 是以 .?A 开头的名字） ----
vts={}
o0=P.r2o(RLO); o1=P.r2o(RHI-1)+1; buf=RAW[o0:o1]
for col in range(RLO+4,RHI-4*1,4):
    o=P.r2o(col)
    if o is None: continue
    if struct.unpack_from('<I',RAW,o)[0]!=0: continue
    td=P.dw(col+0xc)
    if not td or P.where(td)!='.rdata': continue
    nm=P.cstr(td+8,200)
    if not nm or not nm.startswith(b'.?A'): continue
    vt=col+4
    vts[vt]=(col,td,nm.decode('latin1'))
OUT['n_vtables']=len(vts)
OUT['vtable_names']={hex(k):v[2] for k,v in sorted(vts.items())}

# ---- 2. 目标五表 RTTI 全链 ----
tgt=[0x7e4db8,0x7e4dd8,0x7eac28,0x7eac48,0x7eac68,0x7e4db8-0]
tr={}
for vt in (0x7e4db8,0x7e4dd8,0x7eac28,0x7eac48,0x7eac68):
    col=P.dw(vt-4); td=P.dw(col+0xc) if col else None
    chd=td_chd(td) if td else None
    tr[hex(vt)]={'col':hex(col) if col else None,'td':hex(td) if td else None,
      'name':td_name(td).decode('latin1') if td and td_name(td) else None,
      'chd':hex(chd) if chd else None,'chdinfo':chd_info(chd) if chd else None,
      'in_vt_scan':vt in vts}
OUT['target_rtti']=tr

# ---- 3. 73B 同构族：从 0x512ae0 导出通配模板，全 .text 字节枚举 ----
def ins_list(va,lim=400,stop_first_ret=True):
    ins=[];cur=va
    while cur<va+lim:
        o=P.r2o(cur)
        if o is None: break
        g=list(md.disasm(RAW[o:o+15],cur,count=1))
        if not g: break
        i=g[0]; ins.append(i); cur=i.address+i.size
        if stop_first_ret and i.mnemonic in('ret','retn'): break
    return ins
proto_va=0x512ae0
proto=ins_list(proto_va)
plen=proto[-1].address+proto[-1].size-proto_va
wild=[]
for i in proto:
    b=i.bytes
    if i.mnemonic=='mov' and ', 0x' in i.op_str:
        v=int(i.op_str.split(', ')[-1],16)
        if P.where(v) in('.rdata','.data'):
            k=len(b)-4; wild.append((i.address-proto_va+k,4))
    if i.mnemonic in('call','jmp') and i.op_str.startswith('0x'):
        d=len(b)-4; wild.append((i.address-proto_va+d,4))
pw=bytearray(RAW[P.r2o(proto_va):P.r2o(proto_va)+plen])
OUT['proto']={'va':hex(proto_va),'len':plen,'n_ins':len(proto),'rets':[(hex(i.address),i.op_str) for i in proto if i.mnemonic=='ret'],'wild':wild,'sha1_raw':hashlib.sha1(bytes(pw)).hexdigest()[:8]}
anchor=bytes(pw[:6])
hits=[];i=0;tbuf=RAW[P.r2o(TLO):P.r2o(THI-1)+1]
while True:
    i=tbuf.find(anchor,i)
    if i<0: break
    va=TLO+i
    if i+plen<=len(tbuf):
        ok=True
        for (off,ln) in wild: 
            pass
        # 比较非通配区
        mask=bytearray(b'\x01'*plen)
        for (off,ln) in wild:
            if 0<=off and off+ln<=plen:
                for k in range(off,off+ln): mask[k]=0
        for k in range(plen):
            if mask[k] and tbuf[i+k]!=pw[k]: ok=False;break
        if ok: hits.append(va)
    i+=1
OUT['family']={'count':len(hits),'members':[hex(h) for h in hits]}

# ---- 4. 引用映射：.rdata/.data 中指向成员工地址的 dword ----
refs={}
for sec,lo,hi in (('.rdata',RLO,RHI),('.data',DLO,DHI)):
    o0=P.r2o(lo); o1=P.r2o(hi-1)+1
    for off in range(o0,o1-3,4):
        v=struct.unpack_from('<I',RAW,off)[0]
        if v in hits:
            va=lo+(off-o0)
            refs.setdefault(v,[]).append((sec,hex(va)))
OUT['family_refs']={hex(k):v for k,v in sorted(refs.items())}
# 每个成员属于哪张 vtable 的哪个 slot
slotmap={}
for vt,(col,td,nm) in vts.items():
    for s in range(0,40):
        v=P.dw(vt+4*s)
        if v is None or P.where(v)!='.text': break
        if v in hits: slotmap.setdefault(v,[]).append((hex(vt),nm,s))
OUT['family_slots']={hex(k):v for k,v in sorted(slotmap.items())}

# ---- 5. TypeList<int> 0x7e4dd8 slot3/slot5/slot6 前 30 条 ----
def dump(va,lim=300,n=30):
    out=[]
    for i in ins_list(va,lim,False)[:n]:
        out.append('%08x %-22s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
    return out
OUT['typelist_int_bodies']={hex(v):dump(v) for v in (0x477840,0x477870,0x477890,0x477fc0,0x478680)}
print(json.dumps(OUT,ensure_ascii=False,indent=1,default=str))
