# -*- coding: utf-8 -*-
"""R229 m11：两站点类归属定案 —— 0x408080 对象来源链 0x407860→0x4072d0 的 vftable；
   0x4dc760 的 +0x5d4/+0x530 双写 ctor 递归解析类名"""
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
FTGT=set(int(o,16) for a,sz,mn,o in INS if mn in ('call','jmp') and o.startswith('0x'))
DIRECT=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn=='call' and ops.startswith('0x'): DIRECT[int(ops,16)].append(a)
def fbody(fa,maxt=1500):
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
def installs(fa,depth=2,seen=None):
    if seen is None: seen=set()
    if fa in seen or depth<0: return []
    seen.add(fa)
    out=[]
    for ad,sz,mn,ops in fbody(fa):
        if mn=='mov' and ', 0x' in ops:
            try: v=int(ops.split(', ')[1],16)
            except: continue
            if v in VT: out.append((hex(ad),hex(v),VT[v],ops.split(',')[0]))
        if mn=='call' and ops.startswith('0x') and depth>0:
            for t in installs(int(ops,16),depth-1,seen):
                out.append(('via '+hex(ad),)+t[1:])
    return out
def in_span(a):
    out=[]
    for vt,(n,cls) in VTSPAN.items():
        if vt<=a<vt+4*n: out.append((hex(vt),cls,(a-vt)//4))
    return out
def show(lo,hi,label,n=200):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    c=0
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-32s %s"%(i.address,i.op_str,i.mnemonic)); c+=1
        if c>=n: break
print("VT",len(VT),"SLOT",len(SLOT),"call 目标",len(DIRECT))
print("\n###### A 0x408080：对象构造链")
print("0x4072d0 installs:",installs(0x4072d0,2))
print("0x407860 installs:",installs(0x407860,2))
show(0x4072d0,0x407340,'0x4072d0')
print("\n0x407860 全体的 vftable 立即数:",[ (hex(ad),hex(v),VT[v]) for ad,sz,mn,ops in fbody(0x407860) if mn=='mov' and ', 0x' in ops for v in [int(ops.split(', ')[1],16) if ops.split(', ')[1].startswith('0x') else -1] if v in VT])
print("\n###### B 0x4dc760：+0x5d4/+0x530 双写函数及其类")
cand=set()
for ad,sz,mn,ops in INS:
    pass
# 找同时含 +0x5d4 与 +0x530 访问的函数
import re
pat=re.compile(r'\+\s*(0x[0-9a-f]+)\]')
def fnkey(a):
    k=IDX.get(a)
    if k is None: return None
    for x in range(k,-1,-1):
        ad2,sz2,mn2,ops2=INS[x]
        if mn2.startswith('ret') or mn2=='int3':
            y=x+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            return INS[y][0]
    return None
byfn=collections.defaultdict(set)
for ad,sz,mn,ops in INS:
    offs=set(int(m.group(1),16) for m in pat.finditer(ops))
    if offs & {0x5d4,0x530}:
        k=fnkey(ad)
        if k is not None: byfn[k]|=offs
both=[f for f,s in byfn.items() if {0x5d4,0x530}<=s]
print("同时访问 +0x5d4 与 +0x530 的函数数 =",len(both))
for f in sorted(both):
    print("   fn %s installs=%s"% (hex(f), installs(f,2)[:6]))
print("\n0x4dc760 是否在 vftable 跨度内:",in_span(0x4dc760))
print("0x42b420 是否在跨度内:",in_span(0x42b420))
print("0x408080 是否在跨度内:",in_span(0x408080))
print("0x4072d0 是否在跨度内:",in_span(0x4072d0))
