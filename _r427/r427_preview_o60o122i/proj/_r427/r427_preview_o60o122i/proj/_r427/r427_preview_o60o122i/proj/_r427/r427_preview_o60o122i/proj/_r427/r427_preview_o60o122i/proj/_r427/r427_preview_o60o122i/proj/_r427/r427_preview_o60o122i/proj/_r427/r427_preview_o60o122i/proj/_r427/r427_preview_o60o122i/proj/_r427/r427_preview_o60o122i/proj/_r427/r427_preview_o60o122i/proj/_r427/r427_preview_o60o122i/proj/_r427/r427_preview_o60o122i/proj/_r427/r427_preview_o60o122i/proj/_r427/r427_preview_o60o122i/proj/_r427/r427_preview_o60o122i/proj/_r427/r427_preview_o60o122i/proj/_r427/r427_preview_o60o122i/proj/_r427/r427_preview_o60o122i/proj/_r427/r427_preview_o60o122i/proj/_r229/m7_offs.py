# -*- coding: utf-8 -*-
"""R229 m7：偏移反查 —— 谁写 +0x5d4 / +0x530 / +0xa4 / +0xf3，借此定位类"""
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
print("VT",len(VT),"SLOT",len(SLOT))
def sites(off,width='dword'):
    pat=re.compile(r'\[(\w+)(?:\s*\+\s*(\w+)(?:\s*\*\s*\d+)?)?\s*\+\s*(0x[0-9a-f]+|\d+)\]')
    out=[]
    for ad,sz,mn,ops in INS:
        for m in pat.finditer(ops):
            v=int(m.group(3),16) if m.group(3).startswith('0x') else int(m.group(3))
            if v!=off: continue
            w = mn in ('mov','and','or','xor','add','sub') and ops.split(',')[0].strip().endswith(']')
            out.append((hex(ad),mn,ops,'W' if w else 'r'))
    return out
for off in (0x5d4,0x530,0xa4,0xf3):
    s=sites(off)
    ws=[x for x in s if x[3]=='W']
    print("\n### +0x%x 站点 %d（写 %d）"%(off,len(s),len(ws)))
    for x in ws[:20]:
        fa=owner(int(x[0],16))
        print("   W %s %-30s %s | owner %s 槽 %s"%(x[0],x[2],x[1],hex(fa) if fa else None,[(hex(v),j,c) for v,j,c in SLOT.get(fa,[])][:3]))
    for x in s[:6]:
        fa=owner(int(x[0],16))
        print("   r %s %-30s %s | owner %s 槽 %s"%(x[0],x[2],x[1],hex(fa) if fa else None,[(hex(v),j,c) for v,j,c in SLOT.get(fa,[])][:3]))
print("\n--- 0x7c91d0 体 ---")
def show(lo,hi,label,n=80):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    c=0
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-30s %s"%(i.address,i.op_str,i.mnemonic)); c+=1
        if c>=n: break
show(0x7c91d0,0x7c9260,'0x7c91d0')
