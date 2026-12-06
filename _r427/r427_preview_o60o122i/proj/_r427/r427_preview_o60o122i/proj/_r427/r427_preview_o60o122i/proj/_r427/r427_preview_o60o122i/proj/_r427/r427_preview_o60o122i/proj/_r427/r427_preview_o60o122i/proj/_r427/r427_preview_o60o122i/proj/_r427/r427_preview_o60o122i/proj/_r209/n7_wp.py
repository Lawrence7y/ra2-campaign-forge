# -*- coding: utf-8 -*-
import sys,re
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
a=0x6f1090; ins=list(md.disasm(P.RAW[P.r2o(a):P.r2o(a)+0x1600],a))
print('--- loader 0x6f13f0..0x6f1500 ---')
for i in ins:
    if 0x6f13f0<=i.address<0x6f1500:
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('%04x %-22s %-38s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
print('--- 到达点 for 0x763690 (decoder) E8 brute ---')
T0=P.B['.text']['lo']; T1=P.B['.text']['hi_file']
blob=P.RAW[P.r2o(T0):P.r2o(T1)]
import struct
for tgt in (0x763610,0x763690):
    hits=[]
    for i in range(len(blob)-5):
        if blob[i]==0xE8:
            rel=struct.unpack_from('<i',blob,i+1)[0]
            if T0+i+5+rel==tgt: hits.append(T0+i)
    print('E8 -> 0x%x : %d %s'%(tgt,len(hits),[hex(x) for x in hits]))
