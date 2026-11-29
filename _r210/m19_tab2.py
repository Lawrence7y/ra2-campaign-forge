# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
print('== table2 [0x815da8,0x815dbc) = 5 dwords ==')
for k in range(5):
    a=0x815da8+4*k; v=dw(a)
    print('   0x%x = 0x%08x  sec=%s'%(a,v or 0,sec(v) or '-'))
print('== table1 head [0x812000,0x812010) ==')
for k in range(4):
    a=0x812000+4*k; print('   0x%x = 0x%08x'%(a,dw(a) or 0))
print('== decode the 4 non-null table2 entries ==')
def body(va,lim=30):
    o=r2o(va); out=[]
    for k in md.disasm(RAW[o:o+lim*8],va):
        out.append(k)
        if k.mnemonic.startswith('ret'): break
    return out
for k in range(1,5):
    va=dw(0x815da8+4*k)
    b=body(va,30)
    print('  fn 0x%08x (%d insn): %s'%(va,len(b),' ; '.join('%s %s'%(x.mnemonic,x.op_str) for x in b[:10])))
print('== sanity: both ranges have leading NUL padding ==')
print('   dw(0x812000)=0x%08x  dw(0x815da8)=0x%08x'%(dw(0x812000),dw(0x815da8)))
print('   range1 dwords=%d  range2 dwords=%d'%((0x815da4-0x812000)//4,(0x815dbc-0x815da8)//4))
