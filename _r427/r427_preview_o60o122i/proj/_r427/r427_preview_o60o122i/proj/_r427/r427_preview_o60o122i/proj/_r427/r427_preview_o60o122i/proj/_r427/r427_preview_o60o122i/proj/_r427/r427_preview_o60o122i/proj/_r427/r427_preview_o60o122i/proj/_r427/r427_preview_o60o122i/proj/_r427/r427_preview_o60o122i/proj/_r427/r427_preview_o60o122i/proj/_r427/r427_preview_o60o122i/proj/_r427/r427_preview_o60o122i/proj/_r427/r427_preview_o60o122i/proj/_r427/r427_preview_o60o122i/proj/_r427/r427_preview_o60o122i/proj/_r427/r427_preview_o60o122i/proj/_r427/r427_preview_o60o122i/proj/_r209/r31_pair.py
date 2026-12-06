# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
S=[x for x in P.SECS if x['name']=='.text'][0]; TLO=S['lo']; TRAW=P.RAW[S['rawptr']:S['rawptr']+S['rawsize']]
ID2SLOT=[a for a in (0x6e0ad1,0x6e0b94,0x6e0cd0,0x6e0d30,0x6e0e20,0x6e0e90,0x6e1e70,0x6e1ed0,0x6e1f30,0x6e2020,
  0x6e2fd0,0x6e3030,0x6e3090,0x6e30f0,0x6e3150,0x6e31b0,0x6e3210,0x6e3270,0x6e32d0,0x6e461b,0x6f09f8)]
print('== each id2slot call: what is within -0x20 bytes before it ==')
n_before=0
for c in ID2SLOT:
    lo=c-0x20
    prev=[]
    for i in md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x20],lo):
        prev.append((i.address,i.mnemonic,i.op_str))
    v8=[x for x in prev if x[1]=='call' and x[2]=='0x510f60']
    gap=c-v8[-1][0] if v8 else None
    if v8: n_before+=1
    print('   0x%x valid8_before=%s gap=%s'%(c,hex(v8[-1][0]) if v8 else 'NONE',hex(gap) if gap else '-'))
print('paired-before=%d / %d'%(n_before,len(ID2SLOT)))
# +0xc4 writer 0x6f104f context
print('== 0x6f1030..0x6f1070 ==')
for i in md.disasm(P.RAW[P.r2o(0x6f1030):P.r2o(0x6f1030)+0x48],0x6f1030):
    print('   0x%x %-26s %-8s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
