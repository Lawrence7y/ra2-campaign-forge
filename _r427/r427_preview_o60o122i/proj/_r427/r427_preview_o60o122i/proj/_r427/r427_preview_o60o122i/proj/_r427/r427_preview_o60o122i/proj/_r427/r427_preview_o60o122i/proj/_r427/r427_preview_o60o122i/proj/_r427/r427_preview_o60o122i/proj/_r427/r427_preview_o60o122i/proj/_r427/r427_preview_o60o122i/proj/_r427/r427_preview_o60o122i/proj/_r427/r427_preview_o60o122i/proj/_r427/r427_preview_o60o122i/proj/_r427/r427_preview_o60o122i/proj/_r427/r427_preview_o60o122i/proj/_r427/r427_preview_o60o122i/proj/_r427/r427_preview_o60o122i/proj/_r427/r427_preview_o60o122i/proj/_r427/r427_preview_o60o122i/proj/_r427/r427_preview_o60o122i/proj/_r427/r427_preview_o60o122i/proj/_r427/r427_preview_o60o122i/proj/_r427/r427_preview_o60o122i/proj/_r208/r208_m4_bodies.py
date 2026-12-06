# -*- coding: utf-8 -*-
"""R208 m4：目标函数体批量导出 + 0xf2/0xf3 读写语义 + 0x7c91d0/0x7c2654 定性
全程 disasm_lite 全段，单指令 detail"""
import sys, struct, re, bisect
from array import array
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=80):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e] if e>o else DATA[o:o+n]
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[];szs=[];direct=[]
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,int(ops,16)))
        except ValueError: pass
del code
S=set(starts); ALIGNED=set(t for _,_,t in direct); IDX={a:i for i,a in enumerate(starts)}
GC=Cs(CS_ARCH_X86,CS_MODE_32)   # 单条 detail
def one(a):
    sz=szs[IDX[a]]
    g=list(GC.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a))
    return (a,sz,g[0].mnemonic,g[0].op_str)
def body(fa,maxt=800):
    k=IDX.get(fa)
    if k is None: return None
    out=[]
    while k<len(starts) and len(out)<maxt:
        a=starts[k]; t=one(a); out.append(t)
        if t[2].startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            if DATA[f2o(na):f2o(na)+1] in (b'\x90',b'\xcc') or na in ALIGNED: return out
        k+=1
    return out
def show(fa,name=''):
    b=body(fa)
    if b is None: print('\n=== %s NOT START'%hex(fa)); return None
    print('\n=== %s %s %d 条 [%s,%s) %s'%(name,hex(fa),len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1]),byt(fa,12).hex()))
    for a,sz,mn,ops in b: print('   %s %-14s %s'%(hex(a),mn,ops))
    return b
for f,n in [(0x6f06e0,'A'),(0x6f06d9,'B'),(0x6f1360,'C'),(0x6f1740,'D'),
            (0x7bd6a0,'E'),(0x7bda30,'F'),(0x7be660,'G'),(0x7c3700,'H'),
            (0x7c2654,'I'),(0x7c91d0,'J')]:
    show(f,n)
print('\n=== 0x87e7f8 字符串 ===',cstr(0x87e7f8,80))
print('=== 0x87e7f8 dword ===',hex(dw(0x87e7f8)))
