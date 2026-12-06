# -*- coding: utf-8 -*-
"""R208 m3 主会话复算：0x40807d 体 / 0x6f07d9 体 / 0x7c2654 体 + 正反控
全程 disasm_lite，只保留 starts 数组与命中项"""
import sys, struct, re, bisect
from array import array
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dw(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
def cstr(a,n=64):
    o=f2o(a); e=DATA.find(b'\x00',o,o+n)
    return DATA[o:e] if e>o else DATA[o:o+n]
TR=[s for s in SECS if s[0]=='.text'][0]
code=bytes(DATA[TR[3]:TR[3]+TR[4]])
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
starts=[]; szs=[]; direct=[]   # direct: (addr,mn,ops,target)
for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0):
    starts.append(a); szs.append(sz)
    if mn in ('call','jmp') and ops.startswith('0x'):
        try: direct.append((a,mn,ops,int(ops,16)))
        except ValueError: pass
del code
S=set(starts)
ALIGNED=set(t for _,_,_,t in direct)
IDX={a:i for i,a in enumerate(starts)}
print('INS',len(starts))
def body(fa,maxt=600):
    k=IDX.get(fa)
    if k is None: return None
    out=[]
    while k<len(starts) and len(out)<maxt:
        a=starts[k]; sz=szs[k]
        # detail 仅单条
        g=list(md.disasm(bytes(DATA[f2o(a):f2o(a)+sz]),a)); 
        mn=g[0].mnemonic; ops=g[0].op_str
        out.append((a,sz,mn,ops))
        if mn.startswith('ret'):
            na=starts[k+1] if k+1<len(starts) else None
            if na is None: return out
            nb=DATA[f2o(na):f2o(na)+1]
            if nb==b'\x90' or nb==b'\xcc' or na in ALIGNED: return out
        k+=1
    return out
def show(fa,name=''):
    b=body(fa)
    if b is None:
        print('  %s NOT A START'%hex(fa)); return None
    print('\n=== %s %s 体 %d 条 [%s,%s) 首 %s'%(name,hex(fa),len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1]),byt(fa,10).hex()))
    for a,sz,mn,ops in b: print('   %s %-16s %s'%(hex(a),mn,ops))
    return b
# 向上回扫找真实起点
def backscan(target,rng=512):
    out=[]
    for cand in range(target-rng,target+1):
        if cand not in S: continue
        # ret+填充 或 直接 call 目标
        p=starts[IDX[cand]-1] if IDX[cand]>0 else None
        if cand in ALIGNED: out.append((cand,'calltarget')); continue
        if p is not None:
            psz=szs[IDX[p]]
            if DATA[f2o(p):f2o(p)+3][:3].startswith(b'\xc3') or DATA[f2o(p):f2o(p)+1]==b'\xc3':
                out.append((cand,'after-ret'))
    return out
print('\n=== 向上回扫 0x408095 (512B) 候选起点 ===')
print(' '.join('%s(%s)'%(hex(a),k) for a,k in backscan(0x408095)))
print('\n=== 向上回扫 0x6f07d9 (512B) 候选起点 ===')
print(' '.join('%s(%s)'%(hex(a),k) for a,k in backscan(0x6f07d9)))
show(0x40807d,'F_40807d')
show(0x408070,'F_408070')
show(0x4033c6,'F_4033c6')
