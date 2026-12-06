import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
a,hi=0x7d5178,0x7d52b8
while a<hi:
    i=L._insn(a)
    if i is None: print(hex(a),'BAD'); break
    print(f"{i.address:08x} {i.mnemonic:8s} {i.op_str}")
    a=i.address+i.size
