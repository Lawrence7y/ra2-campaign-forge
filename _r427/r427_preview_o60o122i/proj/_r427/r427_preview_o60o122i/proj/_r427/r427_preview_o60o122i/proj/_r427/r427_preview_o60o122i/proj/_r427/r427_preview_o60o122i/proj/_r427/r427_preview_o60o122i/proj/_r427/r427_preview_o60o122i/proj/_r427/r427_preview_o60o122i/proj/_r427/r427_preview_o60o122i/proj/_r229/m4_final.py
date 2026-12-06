# -*- coding: utf-8 -*-
"""R229 m4：两站点类归属定案（vftable 槽成员 + 调用者函数归属 + 常量）"""
import sys, struct, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def cstr(a,n=300):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e].decode('latin1') if e>o else ''
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=DATA[f2o(TEXT_VA0):f2o(TEXT_VA0)+(TEXT_VA1-TEXT_VA0)]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}  # 修 m3 自错 E1：enumerate(INS) 的 a 是四元组
TR=next(s for s in SECS if s[0]=='.text'); TEXT_RVA=TR[1]; TEXT_RAW=TR[3]; TEXT_RS=TR[4]
COL={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-4):
        if w[k] not in (0,1,2) or w[k+2]!=0: continue
        if sec_of(w[k+3])!='.data' or sec_of(w[k+4])!='.rdata': continue
        nm=cstr(w[k+3]+8,300)
        if nm.startswith('.?A') and nm.endswith('@@'): COL[base+4*k]=nm
VT={}
for n,va,vs,raw,rs in SECS:
    if n not in ('.rdata','.data'): continue
    base=va+IMAGEBASE; cnt=rs//4
    w=struct.unpack_from('<%dI'%cnt,DATA,raw)
    for k in range(cnt-1):
        if w[k] in COL and sec_of(w[k+1])=='.text':
            VT[base+4*(k+1)]=(COL[w[k]],base+4*k,bool(w[k]&1))
SLOT=collections.defaultdict(list)
for vt,(cls,colp,flag) in VT.items():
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
def brute(tgt):
    out=[]; i=TEXT_RAW
    while True:
        j=DATA.find(b'\xe8',i)
        if j<0 or j>=TEXT_RAW+TEXT_RS: break
        rel=struct.unpack_from('<i',DATA,j+1)[0]
        va=IMAGEBASE+TEXT_RVA+(j-TEXT_RAW)
        if (va+5+rel)&0xffffffff==tgt: out.append(va)
        i=j+1
    return out
def show(lo,hi,label):
    print("\n--- %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    for i in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-28s %s"%(i.address,i.op_str,i.mnemonic))
def f64(a): return struct.unpack('<d',DATA[f2o(a):f2o(a)+8])[0]
print("COL",len(COL),"VT",len(VT),"槽目标",len(SLOT))

print("\n===== A 0x408080 =====")
print("owner =",hex(owner(0x408080)))
show(0x408080,0x4080a0,'0x408080 函数')
print("槽成员:",[(hex(v),j,c) for v,j,c in SLOT.get(0x408080,[])])
print("调用者 e8:",[(hex(c),hex(owner(c))) for c in brute(0x408080)])
for c in brute(0x408080):
    print("   调用者 %s 所在函数 %s 槽成员:"%(hex(c),hex(owner(c))),[(hex(v),j,cl) for v,j,cl in SLOT.get(owner(c),[])])
print("0x7c91d0 前驱字节(COL?):",byt(0x7c91d0-8,8).hex())
print("0x7c91d0 槽成员:",[(hex(v),j,c) for v,j,c in SLOT.get(0x7c91d0,[])])

print("\n===== B 0x4dc75f =====")
print("owner(0x4dc76d) =",hex(owner(0x4dc76d)))
show(0x4dc75f,0x4dc782,'0x4dc75f 函数')
print("槽成员:",[(hex(v),j,c) for v,j,c in SLOT.get(0x4dc75f,[])])
print("调用者 e8:",[hex(c) for c in brute(0x4dc75f)])
print("fld 常量 [0x7e1718] =",f64(0x7e1718),"  段:",sec_of(0x7e1718))
