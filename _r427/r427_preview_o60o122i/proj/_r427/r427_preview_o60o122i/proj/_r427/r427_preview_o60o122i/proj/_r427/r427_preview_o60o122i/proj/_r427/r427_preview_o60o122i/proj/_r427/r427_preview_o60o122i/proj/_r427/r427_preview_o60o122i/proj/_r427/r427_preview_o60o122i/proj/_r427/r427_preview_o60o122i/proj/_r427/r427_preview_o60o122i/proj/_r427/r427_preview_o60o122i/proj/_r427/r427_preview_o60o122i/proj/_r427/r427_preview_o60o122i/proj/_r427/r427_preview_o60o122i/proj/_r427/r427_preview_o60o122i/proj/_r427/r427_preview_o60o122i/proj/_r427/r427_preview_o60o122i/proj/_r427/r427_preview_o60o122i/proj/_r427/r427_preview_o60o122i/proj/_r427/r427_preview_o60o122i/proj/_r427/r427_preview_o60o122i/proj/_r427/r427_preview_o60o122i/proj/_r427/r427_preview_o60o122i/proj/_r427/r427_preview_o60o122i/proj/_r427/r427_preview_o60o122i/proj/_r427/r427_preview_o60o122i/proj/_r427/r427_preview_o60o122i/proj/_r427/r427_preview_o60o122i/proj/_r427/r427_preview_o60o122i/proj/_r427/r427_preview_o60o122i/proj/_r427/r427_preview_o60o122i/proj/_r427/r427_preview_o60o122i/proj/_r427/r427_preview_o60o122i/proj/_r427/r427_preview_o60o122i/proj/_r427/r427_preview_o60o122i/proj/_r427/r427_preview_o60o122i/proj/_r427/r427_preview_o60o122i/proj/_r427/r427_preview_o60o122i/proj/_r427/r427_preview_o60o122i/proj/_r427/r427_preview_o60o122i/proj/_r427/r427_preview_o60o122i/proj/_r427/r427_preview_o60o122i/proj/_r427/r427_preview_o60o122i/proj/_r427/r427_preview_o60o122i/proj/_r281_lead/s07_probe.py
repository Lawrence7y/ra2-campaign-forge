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
        va+=n
print('=== A immed refs 0xb07e80 / 0x87f7e8 / 0xb07dc8.. ===')
for i in stream():
    s=i.op_str
    for t in ('0xb07e80','0x87f7e8','0xb07dc8','0xb07dcc','0xb07dd0','0xb07dd4'):
        if t in s: print('  0x%x  %s %s   (%s)'%(i.address,i.mnemonic,s,t))
print()
print('=== B [reg+0x38] stores in 0x6a4f00..0x6a8100 ===')
for i in stream():
    if 0x6a4000<=i.address<0x6a8300 and i.mnemonic=='mov' and '+ 0x38]' in i.op_str:
        print('  0x%x  %s %s'%(i.address,i.mnemonic,i.op_str))
print()
print('=== C 0x6ac7c0 (vector elem ctor/dtor?) first 40 insns ===')
for a,b,m,o in txt(0x6ac7c0,0x60): print('  0x%x  %-16s %s %s'%(a,b,m,o))
