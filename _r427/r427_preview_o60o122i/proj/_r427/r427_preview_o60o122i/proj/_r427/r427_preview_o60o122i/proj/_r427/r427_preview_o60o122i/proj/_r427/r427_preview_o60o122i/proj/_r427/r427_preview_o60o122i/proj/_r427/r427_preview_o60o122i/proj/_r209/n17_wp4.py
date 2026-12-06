# -*- coding: utf-8 -*-
import sys,re,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
# locate function start: scan back for prologue from 0x6dd456
lo=0x6dd380
ins=list(md.disasm(P.RAW[P.r2o(lo):P.r2o(lo)+0x400],lo))
print('--- 0x6dd380..0x6dd560 ---')
for i in ins:
    if i.address<0x6dd560:
        s=''
        for tok in re.findall(r'0x8[0-9a-f]{5}',i.op_str):
            c=P.cstr(int(tok,16))
            if c: s=' ; "%s"'%c.decode('latin1')
        print('  %04x %-24s %-44s%s'%(i.address,i.bytes.hex(),i.mnemonic+' '+i.op_str,s))
# who calls into this function? E8 brute to 0x6dd3xx range start
T0=P.B['.text']['lo'];T1=P.B['.text']['hi_file']
blob=P.RAW[P.r2o(T0):P.r2o(T1)]
def callers(t):
    return [T0+i for i in range(len(blob)-5) if blob[i]==0xE8 and T0+i+5+struct.unpack_from('<i',blob,i+1)[0]==t]
print('callers of 0x6dd3d0? probe range:')
for t in range(0x6dd380,0x6dd3f0,0x10):
    c=callers(t)
    if c: print('   0x%x <- %s'%(t,[hex(x) for x in c]))
