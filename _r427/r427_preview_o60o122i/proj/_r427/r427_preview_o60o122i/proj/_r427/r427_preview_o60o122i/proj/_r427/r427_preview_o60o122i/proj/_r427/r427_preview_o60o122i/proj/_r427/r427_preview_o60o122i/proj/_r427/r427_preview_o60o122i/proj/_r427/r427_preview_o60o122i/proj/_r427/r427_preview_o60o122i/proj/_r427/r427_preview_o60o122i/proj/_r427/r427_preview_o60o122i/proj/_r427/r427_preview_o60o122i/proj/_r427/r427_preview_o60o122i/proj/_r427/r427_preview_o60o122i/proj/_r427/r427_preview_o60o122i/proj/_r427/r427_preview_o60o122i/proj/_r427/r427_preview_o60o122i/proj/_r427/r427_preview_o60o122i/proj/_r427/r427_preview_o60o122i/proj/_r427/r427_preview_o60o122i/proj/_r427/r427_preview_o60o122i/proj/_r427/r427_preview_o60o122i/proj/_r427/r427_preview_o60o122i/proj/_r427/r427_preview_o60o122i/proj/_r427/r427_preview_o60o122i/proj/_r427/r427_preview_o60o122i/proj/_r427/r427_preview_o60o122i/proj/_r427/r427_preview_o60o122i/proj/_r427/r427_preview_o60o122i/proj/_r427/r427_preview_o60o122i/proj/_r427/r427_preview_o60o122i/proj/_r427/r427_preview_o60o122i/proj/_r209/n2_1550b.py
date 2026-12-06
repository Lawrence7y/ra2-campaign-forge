# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def body(a,cap=0x1800):
    ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+cap],a))
    out=[]
    for k,i in enumerate(ins):
        out.append(i)
        if i.mnemonic.startswith('ret'):
            nxt=ins[k+1] if k+1<len(ins) else None
            if nxt is None or nxt.mnemonic in ('nop','int3'): break
    return out
B=body(0x6f1550)
print('0x6f1550 ins=%d [0x%x,0x%x)'%(len(B),B[0].address,B[-1].address+B[-1].size))
print('rets:',[(hex(i.address),i.mnemonic,i.op_str,i.bytes.hex()) for i in B if i.mnemonic.startswith('ret')])
# operand parse
MEM=re.compile(r'(byte|word|dword) ptr \[esi \+ (0x[0-9a-f]+)\]')
read_off=[];write_off=[]
for i in B:
    ops=[o.strip() for o in i.op_str.split(',')] if i.op_str else []
    for pi,o in enumerate(ops):
        m=MEM.search(o)
        if m:
            off=int(m.group(2),16)
            if pi==0 and len(ops)>=2: write_off.append((i.address,off,i.mnemonic,i.bytes.hex()))
            else: read_off.append((i.address,off,i.mnemonic,i.bytes.hex()))
print('--- writes:',len(write_off),write_off[:10])
print('--- reads to [esi+off]:',len(read_off))
for r in read_off: print('   %x +0x%x %s %s'%r)
# also [esi+off] with other registers base? check any esi references
print('--- all esi operand lines ---')
for i in B:
    if 'esi' in i.op_str and 'ptr' in i.op_str:
        print('   %x  %s %s'%(i.address,i.mnemonic,i.op_str))
