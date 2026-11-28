# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a in (0x82cff4,0x82d000,0x844750,0x84667c,0x846688,0x81626c,0x817244,0x842f98,0x842fac):
    print('cstr %#x = %r'%(a,P.cstr(a)))
def body(a,cap=3000):
    out=[]
    for i in md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap*8],a):
        out.append(i)
        if i.mnemonic.startswith('ret'): break
    return out
for n,a in (('0x5295f0',0x5295f0),('0x528a10',0x528a10)):
    b=body(a); print('\n=== %s : %d insn ==='%(n,len(b)))
    for i in b[:26]: print('  %x  %-9s %s'%(i.address,i.mnemonic,i.op_str))
    print('   last:',hex(b[-1].address),b[-1].mnemonic,b[-1].op_str)
