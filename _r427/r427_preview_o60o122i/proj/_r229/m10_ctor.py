# -*- coding: utf-8 -*-
"""R229 m10：用 ctor（体内装 vftable 的函数）定位两站点的类：0x407860 / 0x4d31e0 / 0x665650 / 0x710af0 等"""
import sys, struct, collections, re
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
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
FTGT=set(int(o,16) for a,sz,mn,o in INS if mn in ('call','jmp') and o.startswith('0x'))
def owner(a):
    k=IDX.get(a)
    if k is None: return None
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') or mn=='int3':
            y=x+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            return INS[y][0]
    return None
def fbody(fa,maxt=900):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k is not None and k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            y=k+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            if y>=len(INS) or INS[y][0] in FTGT: return out
        k+=1
    return out
def vtinstall(fa):
    out=[]
    for ad,sz,mn,ops in fbody(fa):
        if mn=='mov' and ', 0x' in ops:
            try: v=int(ops.split(', ')[1],16)
            except: continue
            if v in VT: out.append((hex(ad),hex(v),VT[v],ops.split(',')[0]))
    return out
print("VT",len(VT),"SLOT",len(SLOT))
print("\n### 候选 ctor 的 vftable 安装")
for fa in (0x407860,0x407010,0x4d31e0,0x665650,0x710af0,0x759576,0x402650,0x404080,0x720590):
    print("  fn %s -> %s"%(hex(fa),vtinstall(fa)))
print("\n### 0x407860 体")
def show(lo,hi,label,n=120):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    c=0
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-32s %s"%(i.address,i.op_str,i.mnemonic)); c+=1
        if c>=n: break
show(0x407860,0x407920,'0x407860')
show(0x407010,0x407060,'0x407010')
