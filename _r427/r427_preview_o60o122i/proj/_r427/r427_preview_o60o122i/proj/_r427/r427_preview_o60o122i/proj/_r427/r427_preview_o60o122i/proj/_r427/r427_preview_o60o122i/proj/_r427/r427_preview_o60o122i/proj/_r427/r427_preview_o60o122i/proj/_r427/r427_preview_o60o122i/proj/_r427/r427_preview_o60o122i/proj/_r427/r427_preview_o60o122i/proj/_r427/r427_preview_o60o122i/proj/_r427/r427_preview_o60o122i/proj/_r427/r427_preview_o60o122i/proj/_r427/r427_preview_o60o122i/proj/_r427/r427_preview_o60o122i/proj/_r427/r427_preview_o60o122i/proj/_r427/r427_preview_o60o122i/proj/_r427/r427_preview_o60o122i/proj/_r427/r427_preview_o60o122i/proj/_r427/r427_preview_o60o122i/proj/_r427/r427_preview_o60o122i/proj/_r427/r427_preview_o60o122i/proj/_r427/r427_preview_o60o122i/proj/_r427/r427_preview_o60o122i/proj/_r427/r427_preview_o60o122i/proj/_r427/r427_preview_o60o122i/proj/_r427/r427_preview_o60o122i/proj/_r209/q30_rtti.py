# -*- coding: utf-8 -*-
import sys, re
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def rtti(vt):
    col=P.dw(vt-4); 
    if not col: return ('noCOL',None,None)
    td=P.dw(col+0xc)
    if not td: return ('noTD',hex(col),None)
    nm=P.dw(td+8); s=P.cstr(nm) if nm else None
    return (s.decode('latin1') if s else 'noname', hex(col), hex(td))
for vt in (0x7e2000,0x7e1fe4,0x7e1fdc,0x7e1fd4,0x7eab58,0x7eab3c,0x7eab34,0x7eab2c,
           0x7eac28,0x7eac08,0x7eac48,0x7eabe8,0x7eac68,0x7eabc8,0x7eac88,0x7e4db8,0x7e4dd8,
           0x7e2868,0x7eb610,0x7f6218):
    print('vt 0x%08x %-8s %s'%(vt,P.where(vt),rtti(vt)))
print('=== 0x7c8b3d / 0x7c9442 ===')
for t in (0x7c8b3d,0x7c9442):
    o=P.r2o(t); n=0
    for i in md.disasm(P.RAW[o:o+0x40],t):
        print('  %08x %-18s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); n+=1
        if n>=18: break
    print('--')
