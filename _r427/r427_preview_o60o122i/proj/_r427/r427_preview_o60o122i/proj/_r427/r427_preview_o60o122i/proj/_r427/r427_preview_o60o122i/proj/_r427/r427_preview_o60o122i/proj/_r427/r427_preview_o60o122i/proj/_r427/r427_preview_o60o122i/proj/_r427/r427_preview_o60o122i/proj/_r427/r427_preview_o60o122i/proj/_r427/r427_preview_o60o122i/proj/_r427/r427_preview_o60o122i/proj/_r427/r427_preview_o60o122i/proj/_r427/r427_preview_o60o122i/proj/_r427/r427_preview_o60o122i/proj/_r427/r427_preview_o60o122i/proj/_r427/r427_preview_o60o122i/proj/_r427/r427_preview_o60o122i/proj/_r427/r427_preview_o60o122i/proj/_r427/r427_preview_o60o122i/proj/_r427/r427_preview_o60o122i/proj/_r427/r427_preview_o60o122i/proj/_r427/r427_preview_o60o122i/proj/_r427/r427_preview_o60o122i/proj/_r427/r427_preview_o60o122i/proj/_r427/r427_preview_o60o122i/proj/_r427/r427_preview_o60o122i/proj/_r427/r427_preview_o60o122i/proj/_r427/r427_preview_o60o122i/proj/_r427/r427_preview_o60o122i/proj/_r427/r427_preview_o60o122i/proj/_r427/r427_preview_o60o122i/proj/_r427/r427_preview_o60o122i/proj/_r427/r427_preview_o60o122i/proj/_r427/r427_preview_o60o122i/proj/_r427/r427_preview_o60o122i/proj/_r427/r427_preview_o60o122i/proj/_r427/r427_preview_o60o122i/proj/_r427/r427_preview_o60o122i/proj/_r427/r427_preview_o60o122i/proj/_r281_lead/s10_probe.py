import sys; sys.path.insert(0,'_r279')
from n_util import *
import capstone
T0,T1=0x401000,0x401000+0x3df38d
def stream(step=0x8000):
    va=T0
    while va<T1:
        n=min(step,T1-va); b=rd(va,n)
        if b:
            for i in MD.disasm(b,va): yield i
print('=== 1) 0x6a49e0 context (writes 0xb07dc8..0xb07dd4) ===')
for a,b,m,o in txt(0x6a49e0,0x50): print('  0x%x  %-16s %s %s'%(a,b,m,o))
print()
print('=== 2) xrefs to 0xb07e80 family (0xb07e80..0xb08000 immediates) ===')
for i in stream():
    s=i.op_str
    if '0xb07e' in s or '0xb07f' in s:
        print('  0x%x  %s %s'%(i.address,i.mnemonic,s))
print()
print('=== 3) callers of 0x6a80a0 (E8 rel32) ===')
for i in stream():
    if i.mnemonic=='call' and '0x6a80a0' in i.op_str:
        print('  0x%x  %s %s'%(i.address,i.mnemonic,i.op_str))
