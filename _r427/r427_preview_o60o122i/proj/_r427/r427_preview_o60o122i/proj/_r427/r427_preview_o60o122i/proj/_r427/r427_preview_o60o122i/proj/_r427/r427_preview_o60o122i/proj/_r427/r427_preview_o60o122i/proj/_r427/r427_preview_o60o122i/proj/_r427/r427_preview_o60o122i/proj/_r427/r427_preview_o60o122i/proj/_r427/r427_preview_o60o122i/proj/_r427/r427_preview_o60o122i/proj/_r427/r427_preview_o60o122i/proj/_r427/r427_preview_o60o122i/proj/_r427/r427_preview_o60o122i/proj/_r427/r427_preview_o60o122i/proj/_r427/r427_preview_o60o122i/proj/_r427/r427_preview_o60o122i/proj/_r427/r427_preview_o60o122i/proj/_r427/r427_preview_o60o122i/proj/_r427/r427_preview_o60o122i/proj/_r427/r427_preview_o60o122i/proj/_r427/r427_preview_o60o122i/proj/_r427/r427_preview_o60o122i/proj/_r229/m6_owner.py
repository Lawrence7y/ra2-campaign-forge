# -*- coding: utf-8 -*-
"""R229 m6：0x4dc760 / 0x408080 的类归属（宿主函数是否 vftable 槽 + 体内 vftable 安装 + 调用者常量串）"""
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
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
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
def fbody(fa,maxt=700):
    k=IDX.get(fa); out=[]
    while k is not None and k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            y=k+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            if y>=len(INS) or INS[y][0] in FTGT: return out
        k+=1
    return out
FTGT=set(int(o,16) for a,sz,mn,o in INS if mn in ('call','jmp') and o.startswith('0x'))
print("VT",len(VT),"SLOT",len(SLOT))
def installs(fa):
    b=fbody(fa); out=[]
    for ad,sz,mn,ops in b:
        if mn=='mov' and ', 0x' in ops:
            try: v=int(ops.split(', ')[1],16)
            except: continue
            if v in VT: out.append((hex(ad),hex(v),VT[v]))
    return b,out
for t in (0x4dc760,0x408080,0x720590,0x75230a,0x752af5):
    b,ins=installs(t)
    print("\n== fn %s (%d 条, 到 %s) 槽成员 %s 体内安装 %s"%(hex(t),len(b),hex(b[-1][0]),[(hex(v),j,c) for v,j,c in SLOT.get(t,[])],ins))
print("\n--- 常量串 ---")
for s in (0x844750,0x84667c,0x846688):
    print("  %s : %r  段 %s"%(hex(s),cstr(s,64),sec_of(s)))
print("\n--- 0x4dc760 三调用者函数体 ---")
for c in (0x42b50e,0x42bec3,0x42c2ba):
    fa=owner(c); b,ins=installs(fa)
    print("  call@%s owner=%s (%d 条) 槽成员 %s 安装 %s"%(hex(c),hex(fa),len(b),[(hex(v),j,cl) for v,j,cl in SLOT.get(fa,[])],ins))
    for ad,sz,mn,ops in b[:14]: print("      %08x %-28s %s"%(ad,ops,mn))
