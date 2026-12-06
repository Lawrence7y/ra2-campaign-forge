# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def tdname(td):
    b=P.cstr(td+8,200) if td and P.r2o(td) else None
    return b.decode('latin1') if b else None
def chain(vt):
    col=P.dw(vt-4); mdisp=P.dw(col+4); chd=P.dw(col+0x10)
    out=[]
    if chd and P.r2o(chd):
        nb=P.dw(chd+8); arr=P.dw(chd+0xc)
        for k in range(min(nb or 0,12)):
            bcd=P.dw(arr+4*k); bt=P.dw(bcd)
            out.append((P.dw(bcd+4),hex(bcd),hex(bt),tdname(bt)))
    return col,mdisp,chd,out
for vt in (0x7f47d0,0x7eab58):
    col,mdsp,chd,names=chain(vt)
    print('vt=0x%x col=0x%x mdisp=%d chd=0x%x'%(vt,col,mdsp,chd))
    for k,x in enumerate(names): print('   [%d] %s'%(k,x))
# 0x511850 精确边界
lo=0x511850
b=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x1000],lo))
for k,i in enumerate(b):
    if i.mnemonic.startswith('ret'):
        print('ret#%d 0x%x %s %s (ins idx %d)'%(k,i.address,i.bytes.hex(),i.op_str,k))
        if k>670: pass
print('--- bytes around 0x512150 ---')
print(P.RAW[P.r2o(0x512140):P.r2o(0x512140)+0x30].hex())
for i in md.disasm(P.RAW[P.r2o(0x512140):P.r2o(0x512140)+0x30],0x512140):
    print('   0x%x %-24s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
