# -*- coding: utf-8 -*-
"""严格配对：0x6f1090 内 push key -> call reader -> 随后第一个 [esi+off] 写站。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
b=list(md.disasm(P.RAW[P.r2o(0x6f1090):P.r2o(0x6f1542)],0x6f1090))
READERS={0x5295f0:'bool(byte)',0x5276d0:'int(dword)',0x528a10:'id(dword)'}
WR=re.compile(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\], (al|ax|eax|cl|cx|ecx|dl|dx|edx)$')
KEYS=[]
for k,i in enumerate(b):
    if i.mnemonic=='push' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        v=int(i.op_str,16)
        if P.where(v) in ('.data','.rdata'):
            s=P.cstr(v)
            if s and 2<=len(s)<=36 and all(32<=c<127 for c in s) and not s.startswith(b'%'):
                KEYS.append((k,v,s))
print('候选 key push = %d 条\n'%len(KEYS))
print('%-32s %-10s %-26s %-9s'%('KEY','KEY@','WRITE','READER'))
rows=[]
for k,v,s in KEYS:
    # 找 k 之后第一个 reader call
    ridx=None
    for j in range(k,min(len(b),k+12)):
        if b[j].mnemonic=='call' and int(b[j].op_str,16) in READERS: ridx=j; break
    if ridx is None: continue
    rd=READERS[int(b[ridx].op_str,16)]
    w=None
    for j in range(ridx,min(len(b),ridx+8)):
        m=WR.match(b[j].op_str)
        if m and b[j].mnemonic=='mov': w=(b[j].address,m.group(1),int(m.group(2),16),m.group(3),b[j].bytes.hex()); break
    rows.append((s,v,w,rd))
    print('%-32s %#-10x %-26s %-9s'%(s,v,('%s [esi+%#x], %s @%#x'%(w[1],w[2],w[3],w[0])) if w else 'NONE',rd))
print('\n==== 关键结论表：TeamTypeClass +0xf0..+0xf7 语义 ====')
for s,v,w,rd in rows:
    if w and 0xf0<=w[2]<=0xf7:
        print('  +%#04x = %-32s (%s, 写站 %#x, 字节 %s)'%(w[2],s,w[1],w[0],w[4]))
print('\n==== audit 上下文：+0xf2 的读-改-写 ====')
for i in b:
    if 0x6f1360<=i.address<=0x6f13a0:
        print('  %x  %-9s %-44s | %s'%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
