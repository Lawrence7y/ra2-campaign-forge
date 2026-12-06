# -*- coding: utf-8 -*-
"""R208 第三段：0x6f1090（TeamTypeClass vtable 0x7f47d0 slot[25]）INI 装载器 键->偏移 全表。"""
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
b=list(md.disasm(P.RAW[P.r2o(0x6f1090):P.r2o(0x6f1542)],0x6f1090))
print('0x6f1090 body=%d span=[%x,%x)'%(len(b),b[0].address,b[-1].address+b[-1].size))
print('\n=== 键名 push 与随后写站 ===')
for k,i in enumerate(b):
    if i.mnemonic=='push' and re.match(r'^0x[0-9a-f]+$',i.op_str):
        v=int(i.op_str,16)
        if P.where(v) in ('.data','.rdata'):
            s=P.cstr(v)
            if s and 2<=len(s)<40 and all(32<=c<127 for c in s):
                # 其后 12 条内的写站
                wr=[(b[j].address,b[j].op_str) for j in range(k,min(len(b),k+14))
                    if b[j].mnemonic=='mov' and re.match(r'^(byte|word|dword) ptr \[esi \+ 0x[0-9a-f]+\], (al|ax|eax|cl|cx|ecx|dl|dx|edx)$',b[j].op_str)]
                cal=[(b[j].address,b[j].op_str) for j in range(k,min(len(b),k+14)) if b[j].mnemonic=='call']
                print('  key %-32r @%#x  calls=%s  write=%s'%(s,v,[c[1] for c in cal][:1],[w[1] for w in wr][:1]))
print('\n=== 0x6f1090 内全部 call 目标 ===')
from collections import Counter
c=Counter(i.op_str for i in b if i.mnemonic=='call')
for k2,v2 in c.most_common(): print('  %-18s x%d'%(k2,v2))
print('\n=== 写站全表（mov [esi+off], reg）===')
for i in b:
    m=re.match(r'^(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\], (r|e)',i.op_str)
    if m and i.mnemonic=='mov': print('  %#x  %-46s | %s'%(i.address,i.op_str,i.bytes.hex()))
