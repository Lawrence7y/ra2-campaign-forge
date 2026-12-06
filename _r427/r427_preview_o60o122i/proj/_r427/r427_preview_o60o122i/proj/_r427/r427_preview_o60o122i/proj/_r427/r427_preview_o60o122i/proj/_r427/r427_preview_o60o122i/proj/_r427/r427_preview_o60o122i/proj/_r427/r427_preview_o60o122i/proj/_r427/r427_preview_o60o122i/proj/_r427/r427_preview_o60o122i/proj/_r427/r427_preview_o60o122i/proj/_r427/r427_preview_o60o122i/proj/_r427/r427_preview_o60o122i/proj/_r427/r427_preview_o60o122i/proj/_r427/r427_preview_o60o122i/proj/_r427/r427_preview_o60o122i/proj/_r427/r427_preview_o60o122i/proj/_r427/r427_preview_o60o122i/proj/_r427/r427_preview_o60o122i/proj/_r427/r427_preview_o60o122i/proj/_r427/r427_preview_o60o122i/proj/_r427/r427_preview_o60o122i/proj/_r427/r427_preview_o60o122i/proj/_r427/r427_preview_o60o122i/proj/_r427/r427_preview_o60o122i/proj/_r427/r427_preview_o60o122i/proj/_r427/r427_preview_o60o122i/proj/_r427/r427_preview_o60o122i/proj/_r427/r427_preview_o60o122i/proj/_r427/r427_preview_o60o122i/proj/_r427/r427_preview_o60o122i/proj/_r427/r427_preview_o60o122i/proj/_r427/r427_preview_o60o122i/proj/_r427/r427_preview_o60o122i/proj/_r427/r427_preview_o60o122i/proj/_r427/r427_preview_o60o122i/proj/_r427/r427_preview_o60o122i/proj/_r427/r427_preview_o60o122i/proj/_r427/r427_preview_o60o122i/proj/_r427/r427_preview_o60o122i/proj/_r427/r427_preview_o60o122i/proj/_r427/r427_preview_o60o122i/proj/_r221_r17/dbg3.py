import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
def ins(a): return L._insn(a)
print('4fab stats',stats(0x7d4fab))
print('4fab insns:')
for i in L.cfg(0x7d4fab): print(hex(i.address),i.mnemonic,i.op_str)
print('--- push runs before each call in 0x7d4fcc ---')
for call in (0x7d5065,0x7d50b4,0x7d50e3,0x7d50f8):
    a=call-1; out=[]
    while a>=0x7d4fcc:
        i=ins(a)
        if i.mnemonic=='push' and i.address+i.size==(out[0][0] if out else call):
            out.insert(0,(i.address,i.op_str)); a=i.address-1
        else: break
    print(hex(call),'pushes',len(out),[o for _,o in out])
