# -*- coding: utf-8 -*-
"""R229 m9：0x408080 家族（同区小函数）→ vftable 槽归属 + 类名；0x4dc760 的 +0x5d4 写入者类归属"""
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
    VTSPAN[vt]=j
print("VT",len(VT),"SLOT",len(SLOT))
print("\n### 0x407f00..0x408200 区间的槽成员（找类名）")
for t in sorted(SLOT):
    if 0x407f00<=t<0x408200:
        print("   %s -> %s"%(hex(t),[(hex(v),j,c) for v,j,c in SLOT[t]]))
print("\n### vftable 跨度含 0x408080..0x4080a0 槽的表（若函数在表中）")
for vt in sorted(VTSPAN):
    n=VTSPAN[vt]
    for j in range(n):
        if 0x408070<=dwh(vt+4*j)<0x4080a5:
            print("   vt %s cls %s slot %d = %s"%(hex(vt),VT[vt],j,hex(dwh(vt+4*j))))
def show(lo,hi,label):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-32s %s"%(i.address,i.op_str,i.mnemonic))
show(0x407f60,0x408080,'0x408080 前邻')
print("\n### 0x408080 家族（0x408080..0x4081ff）全部函数首指令")
k=IDX[0x408080]
seen=set()
for x in range(IDX[0x407f60],IDX.get(0x408200,len(INS)-1)):
    ad,sz,mn,ops=INS[x]
print("\n### 0x4d9960（写 +0x5d4 的 FootClass 槽 10）体")
show(0x4d9960,0x4d99c0,'0x4d9960')
print("\n### 0x4d31e0（同时写 +0x5d4 与 +0x530）体前 40 条")
show(0x4d31e0,0x4d3290,'0x4d31e0')
