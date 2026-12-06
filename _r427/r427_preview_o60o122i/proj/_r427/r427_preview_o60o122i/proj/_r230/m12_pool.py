# -*- coding: utf-8 -*-
"""R230 m12：0x4035f0 池分配器 ecx 语义 + 0x4073c0/0x4073e0 + [ebx+0x10] 与 this"""
import sys, struct, re, collections
sys.path.insert(0,'_r227')
from lib_pe import DATA, f2o, sec_of, SECS, TEXT_VA0, TEXT_VA1, IMAGEBASE
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
def byt(a,n): return DATA[f2o(a):f2o(a)+n]
def dwh(a): return struct.unpack_from('<I',DATA,f2o(a))[0]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
TR=[s for s in SECS if s[0]=='.text'][0]
code=DATA[TR[3]:TR[3]+TR[4]]
INS=[(a,sz,mn,ops) for a,sz,mn,ops in md.disasm_lite(code,TEXT_VA0)]
IDX={i[0]:k for k,i in enumerate(INS)}
ALIGNED=collections.defaultdict(list)
for a,sz,mn,ops in INS:
    if mn in ('call','jmp') and ops.startswith('0x'): ALIGNED[int(ops,16)].append(a)
def body(fa,maxt=4000):
    k=IDX.get(fa); out=[]
    if k is None: return out
    while k<len(INS) and len(out)<maxt:
        ad,sz,mn,ops=INS[k]; out.append((ad,sz,mn,ops))
        if mn.startswith('ret'):
            nx=INS[k+1] if k+1<len(INS) else None
            if nx is None: return out
            if nx[2]=='nop' or DATA[f2o(nx[0]):f2o(nx[0])+1]==b'\xcc' or nx[0] in ALIGNED: return out
        k+=1
    return out
print('=== T1 0x4035f0 体内所有触及 ecx 的指令 ===')
b=body(0x4035f0)
print([(hex(x[0]),x[2],x[3]) for x in b if re.search(r'\becx\b',x[3])])
print('\n=== T2 0x4073c0 / 0x4073e0 / 0x4072c0 ===')
for f in (0x4073c0,0x4073e0,0x4072c0):
    bb=body(f)
    print('--- %s %d 条 [%s,%s)'%(hex(f),len(bb),hex(bb[0][0]),hex(bb[-1][0]+bb[-1][1])))
    for ad,sz,mn,ops in bb[:18]: print('    %s %-16s %s'%(hex(ad),mn,ops))
print('\n=== T3 0x407860 首 14 条（[esp+8] 存 this，5 次 push 后 [esp+0x10]） ===')
for ad,sz,mn,ops in body(0x407860)[:14]: print('   %s %-18s %s'%(hex(ad),mn,ops))
