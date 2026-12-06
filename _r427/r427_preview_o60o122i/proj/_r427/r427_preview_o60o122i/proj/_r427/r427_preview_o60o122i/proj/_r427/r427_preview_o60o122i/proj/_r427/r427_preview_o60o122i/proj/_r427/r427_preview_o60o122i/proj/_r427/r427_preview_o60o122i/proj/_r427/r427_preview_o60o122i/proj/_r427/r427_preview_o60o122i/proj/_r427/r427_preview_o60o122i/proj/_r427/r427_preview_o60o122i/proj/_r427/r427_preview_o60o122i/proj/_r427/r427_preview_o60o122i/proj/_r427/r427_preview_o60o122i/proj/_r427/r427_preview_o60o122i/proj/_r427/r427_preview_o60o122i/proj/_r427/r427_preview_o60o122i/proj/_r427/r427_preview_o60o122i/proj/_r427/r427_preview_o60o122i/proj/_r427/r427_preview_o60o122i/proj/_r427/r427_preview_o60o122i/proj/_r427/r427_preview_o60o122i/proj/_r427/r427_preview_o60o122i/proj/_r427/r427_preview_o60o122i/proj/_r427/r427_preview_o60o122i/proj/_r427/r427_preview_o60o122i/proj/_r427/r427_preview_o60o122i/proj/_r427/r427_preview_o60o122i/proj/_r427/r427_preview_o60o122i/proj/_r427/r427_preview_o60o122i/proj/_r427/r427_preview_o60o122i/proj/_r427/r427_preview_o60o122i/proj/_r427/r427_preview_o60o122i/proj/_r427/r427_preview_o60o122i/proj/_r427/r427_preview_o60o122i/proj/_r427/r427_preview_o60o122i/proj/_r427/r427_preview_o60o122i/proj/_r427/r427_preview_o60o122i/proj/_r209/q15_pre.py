import sys
ROOT='/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT+'/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
lo,hi=0x511c40,0x511db0
o=P.r2o(lo)
for i in md.disasm(P.RAW[o:o+(hi-lo)],lo):
    print('%08x %-20s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str))
