import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
from lib_r220 import *
import lib_r220 as L
_insn=L._insn
for lo,hi,name in ((0x7d4fcc,0x7d5178,'F_4fcc'),(0x7d45df,0x7d461e,'F_45df')):
    a=lo
    while a<hi:
        i=_insn(a)
        if i is None: print(hex(a),'BAD'); break
        print(f"{name} {i.address:08x} {i.mnemonic:8s} {i.op_str}")
        a=i.address+i.size
