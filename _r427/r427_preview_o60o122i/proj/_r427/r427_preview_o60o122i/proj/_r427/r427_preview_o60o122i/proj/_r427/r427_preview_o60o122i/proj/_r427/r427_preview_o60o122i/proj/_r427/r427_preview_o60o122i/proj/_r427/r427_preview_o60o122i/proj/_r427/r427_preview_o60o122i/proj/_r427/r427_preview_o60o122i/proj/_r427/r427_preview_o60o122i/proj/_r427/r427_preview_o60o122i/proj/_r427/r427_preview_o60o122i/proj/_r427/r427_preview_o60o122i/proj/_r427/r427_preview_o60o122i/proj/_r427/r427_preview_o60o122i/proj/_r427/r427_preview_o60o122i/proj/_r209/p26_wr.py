# -*- coding: utf-8 -*-
"""复核审计 A7 补充（写点 6 处）与 A5 补充（0x4755a0 新建 House 路径）。"""
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]
raw=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]; lo=S['lo']
TARG=[0xa83c9c,0xa83ca8]
w={t:[] for t in TARG}; r={t:[] for t in TARG}
cur=0
while cur<len(raw):
    n=min(0x10000,len(raw)-cur); consumed=0
    for a,sz,mn,op in md.disasm_lite(raw[cur:cur+n],lo+cur):
        consumed=a+sz-(lo+cur)
        for t in TARG:
            if '0x%x'%t in op:
                (w if mn=='mov' and op.startswith('dword ptr [0x') else r)[t].append((a,mn,op))
    cur += consumed if consumed==n else (consumed+1 if consumed>0 else 1)
for t in TARG:
    print('0x%-8x total=%d writes=%d %s'%(t,len(w[t])+len(r[t]),len(w[t]),[hex(a) for a,_,_ in w[t]]))
print('=== 0x7c8e17 / 0x5113f0 语义')
for f,n in ((0x7c8e17,0x30),(0x5113f0,0x60)):
    print('--- 0x%x'%f)
    for i in list(md.disasm(P.RAW[P.r2o(f):P.r2o(f)+n],f)):
        print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
print('=== 0x4755a0..0x4755c8 复述')
for i in list(md.disasm(P.RAW[P.r2o(0x4755a0):P.r2o(0x4755a0)+0x28],0x4755a0)):
    print('   %04x %-20s %s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str))
