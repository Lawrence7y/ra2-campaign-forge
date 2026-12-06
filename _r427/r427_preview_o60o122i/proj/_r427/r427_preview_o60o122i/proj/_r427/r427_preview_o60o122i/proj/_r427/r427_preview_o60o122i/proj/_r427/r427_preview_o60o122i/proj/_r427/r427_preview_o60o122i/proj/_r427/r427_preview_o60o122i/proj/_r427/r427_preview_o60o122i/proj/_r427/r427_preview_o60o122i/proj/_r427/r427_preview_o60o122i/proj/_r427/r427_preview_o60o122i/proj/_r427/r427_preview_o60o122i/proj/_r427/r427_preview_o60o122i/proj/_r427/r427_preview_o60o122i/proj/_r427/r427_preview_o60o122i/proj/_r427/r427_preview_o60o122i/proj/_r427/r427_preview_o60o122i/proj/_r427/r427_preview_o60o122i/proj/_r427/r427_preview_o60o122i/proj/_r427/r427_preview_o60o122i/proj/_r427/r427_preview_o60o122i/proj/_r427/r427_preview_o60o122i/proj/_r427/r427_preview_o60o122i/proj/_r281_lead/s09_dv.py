import sys; sys.path.insert(0,'_r279')
from n_util import *
print('=== 0x4068f0 full (DynamicVectorClass 3-arg ctor) ===')
for a,b,m,o in txt(0x4068f0,0x30): print('  0x%x  %-16s %s %s'%(a,b,m,o))
print()
print('=== who writes 0xb07dc8..0xb07dd4 (immediate-addressed stores) ===')
import capstone
T0,T1=0x401000,0x401000+0x3df38d
def stream(step=0x8000):
    va=T0
    while va<T1:
        n=min(step,T1-va); b=rd(va,n)
        if b:
            for i in MD.disasm(b,va): yield i
        va+=n
for i in stream():
    if i.mnemonic in ('mov','add','sub','inc','dec','or','and') and '0xb07d' in i.op_str:
        print('  0x%x  %s %s'%(i.address,i.mnemonic,i.op_str))
