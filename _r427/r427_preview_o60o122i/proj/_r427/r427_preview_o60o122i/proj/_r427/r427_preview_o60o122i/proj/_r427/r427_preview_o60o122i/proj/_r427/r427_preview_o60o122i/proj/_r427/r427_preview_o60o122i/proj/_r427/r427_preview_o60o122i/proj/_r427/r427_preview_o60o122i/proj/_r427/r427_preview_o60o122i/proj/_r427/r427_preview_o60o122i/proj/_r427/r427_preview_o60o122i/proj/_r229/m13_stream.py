# -*- coding: utf-8 -*-
"""R229 m13：0x407860 完整体 + 0x8162c8 常量 + 其 vftable 归属（找宿主类名）"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=200):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,200)
        if nm.startswith('.?A') and nm.endswith('@@'): COL[base+4*k]=nm
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text': VT[base+4*(k+1)]=COL[w[k]]
SLOT=collections.defaultdict(list)
VTSPAN={}
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
    VTSPAN[vt]=(j,cls)
CALLERS=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): CALLERS[int(ops,16)].append((a,mn))
def in_span(a):
    out=[]
    for vt,(n,cls) in VTSPAN.items():
        if vt<=a<vt+4*n: out.append((hex(vt),cls,(a-vt)//4))
    return out
print("VT",len(VT),"槽目标",len(SLOT))
print("\n### 0x407860 完整体（到 0x4079a0）")
for i in md.disasm(byt(0x407860,0x140),0x407860):
    print("   %08x  %-34s %s"%(i.address,i.op_str,i.mnemonic))
print("\n### 0x407860 体内 vftable 立即数 / 0x8162c8")
body=[(a,sz,mn,ops) for a,sz,mn,ops in INS if 0x407860<=a<0x4079a0]
for ad,sz,mn,ops in body:
    if ', 0x' in ops:
        try: v=int(ops.split(', ')[1],16)
        except: continue
        if v in VT: print("   VFT %08x -> %s %s (%s)"%(ad,hex(v),VT[v],ops.split(',')[0]))
print("   0x8162c8 处字节:",byt(0x8162c8,16).hex(),"| 字符串:",repr(cstr(0x8162c8,16)),"| 段",sec_of(0x8162c8))
print("   0x8162c8 是否 vftable 基址:",VT.get(0x8162c8),"前驱 COL:",hex(dwh(0x8162c8-4)),COL.get(dwh(0x8162c8-4)))
print("   0x8162c8 是否在某个 vftable 跨度内:",in_span(0x8162c8))
print("\n### 0x407860 体内全部 32 位常数")
print("  ",[hex(int(o.split(', ')[1],16)) for a,sz,m,o in body if ', 0x' in o and o.split(', ')[1].startswith('0x')])
print("\n### 0x407860 调用者")
for c,m in CALLERS.get(0x407860,[]): print("   %s %s"%(hex(c),m))
print("### 0x407860 每个调用点前 6 条")
for c,m in CALLERS.get(0x407860,[]):
    print("  -- around %s"%hex(c))
    for i in md.disasm(byt(c-0x18,0x20),c-0x18): print("     %08x %-30s %s"%(i.address,i.op_str,i.mnemonic))
print("\n### 0x7c91d0 是否 strncpy：入口 3 参 + 返回")
for i in list(md.disasm(byt(0x7c91d0,0x30),0x7c91d0))[:10]: print("   %08x %-30s %s"%(i.address,i.op_str,i.mnemonic))
print("   0x7c91d0 调用者数:",len(CALLERS.get(0x7c91d0,[])))
print("   0x7c91d0 在 vftable 跨度内:",in_span(0x7c91d0))
