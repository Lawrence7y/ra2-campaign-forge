# -*- coding: utf-8 -*-
"""R230 m6：0x407860 完整体 + 0x7c8e17/0x7c8e00 分配器族 + 0x1b58 对象头部结构"""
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
b=body(0x407860)
print('=== 0x407860 完整体 %d 条 [%s,%s) ==='%(len(b),hex(b[0][0]),hex(b[-1][0]+b[-1][1])))
for ad,sz,mn,ops in b: print('  %s %-20s %s'%(hex(ad),mn,ops))
print('\n=== 0x7c8e17 及邻域（分配器族） ===')
for f in (0x7c8e17,):
    bb=body(f)
    print(hex(f),len(bb),'条')
    for ad,sz,mn,ops in bb[:25]: print('   %s %-16s %s'%(hex(ad),mn,ops))
print('前 0x30 字节 0x7c8e00:',byt(0x7c8e00,0x30).hex())
print('\n=== 0x1b58 全 imm32 出现（E5 订正：m2 用 push 0x1b58 找 0 命中，实为 mov eax,0x1b58） ===')
imm=struct.pack('<I',0x1b58); i=TR[3]; hits=[]
while True:
    j=DATA.find(imm,i)
    if j<0: break
    hits.append(IMAGEBASE+TR[1]+(j-TR[3])); i=j+1
print('命中',len(hits),[hex(x) for x in hits])
for a in hits:
    print(' ',hex(a),byt(a-6,14).hex())
