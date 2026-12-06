# -*- coding: utf-8 -*-
"""R229 m3：修正 vftable 槽基址（COL 指针下一 dword 起才是槽）+ 两站点类归属 + 0x7c91d0 语义"""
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
            VT[base+4*(k+1)]=COL[w[k]]     # 修正：槽基址 = COL 指针的下一 dword
SLOT=collections.defaultdict(list)
for vt,cls in VT.items():
    j=0
    while sec_of(dwh(vt+4*j))=='.text':
        SLOT[dwh(vt+4*j)].append((vt,j,cls)); j+=1
print("COL",len(COL),"vftable(槽基址)",len(VT),"唯一槽目标",len(SLOT))
print("抽检 0x7ed480 归属:",VT.get(0x7ed480),"0x7ed9bc:",VT.get(0x7ed9bc),"0x7f47d0:",VT.get(0x7f47d0))

def brute(tgt):
    out=[]; i=TEXT_RAW; pat=b'\xe8'
    while True:
        j=DATA.find(pat,i)
        if j<0 or j>=TEXT_RAW+TEXT_RS: break
        if j+5<=len(DATA):
            rel=struct.unpack_from('<i',DATA,j+1)[0]
            callva=IMAGEBASE+TEXT_RVA+(j-TEXT_RAW)
            if (callva+5+rel)&0xffffffff==tgt: out.append(callva)
        i=j+1
    return out
def dis(lo,hi,label=''):
    print("\n--- disasm %s [%s,%s) ---"%(label,hex(lo),hex(hi)))
    for a,sz,mn,ops in md.disasm(byt(lo,hi-lo),lo):
        print("   %08x  %-26s %s"%(a,ops,mn))
print("site 0x4dc752..0x4dc790 字节:",byt(0x4dc752,0x40).hex())
dis(0x4dc740,0x4dc790,'0x4dc76d 宿主')
# 找 0x4dc76d 类归属：宿主函数起点
def owner(a):
    k=IDX.get(a)
    if k is None:
        print("  %s 不是指令起点"%hex(a)); return None
    for x in range(k,-1,-1):
        ad,sz,mn,ops=INS[x]
        if mn.startswith('ret') or mn=='int3':
            y=x+1
            while y<len(INS) and INS[y][2]=='nop': y+=1
            return INS[y][0]
    return None
for t in (0x4dc76c,0x4dc76d,0x4dc75f,0x4dc760,0x4dc761):
    print("owner(%s) ="%hex(t), owner(t) and hex(owner(t)))
