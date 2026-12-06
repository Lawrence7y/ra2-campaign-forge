import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
def dump(lo,hi,name):
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None: print(hex(a),'BAD'); return
        print(f"{name} {i.address:08x} {i.mnemonic:8s} {i.op_str}")
        a=i.address+i.size
dump(0x7d4ce0,0x7d4d24,'TZSET')
print('---')
dump(0x7d4d24,0x7d4dc0,'TZP')
