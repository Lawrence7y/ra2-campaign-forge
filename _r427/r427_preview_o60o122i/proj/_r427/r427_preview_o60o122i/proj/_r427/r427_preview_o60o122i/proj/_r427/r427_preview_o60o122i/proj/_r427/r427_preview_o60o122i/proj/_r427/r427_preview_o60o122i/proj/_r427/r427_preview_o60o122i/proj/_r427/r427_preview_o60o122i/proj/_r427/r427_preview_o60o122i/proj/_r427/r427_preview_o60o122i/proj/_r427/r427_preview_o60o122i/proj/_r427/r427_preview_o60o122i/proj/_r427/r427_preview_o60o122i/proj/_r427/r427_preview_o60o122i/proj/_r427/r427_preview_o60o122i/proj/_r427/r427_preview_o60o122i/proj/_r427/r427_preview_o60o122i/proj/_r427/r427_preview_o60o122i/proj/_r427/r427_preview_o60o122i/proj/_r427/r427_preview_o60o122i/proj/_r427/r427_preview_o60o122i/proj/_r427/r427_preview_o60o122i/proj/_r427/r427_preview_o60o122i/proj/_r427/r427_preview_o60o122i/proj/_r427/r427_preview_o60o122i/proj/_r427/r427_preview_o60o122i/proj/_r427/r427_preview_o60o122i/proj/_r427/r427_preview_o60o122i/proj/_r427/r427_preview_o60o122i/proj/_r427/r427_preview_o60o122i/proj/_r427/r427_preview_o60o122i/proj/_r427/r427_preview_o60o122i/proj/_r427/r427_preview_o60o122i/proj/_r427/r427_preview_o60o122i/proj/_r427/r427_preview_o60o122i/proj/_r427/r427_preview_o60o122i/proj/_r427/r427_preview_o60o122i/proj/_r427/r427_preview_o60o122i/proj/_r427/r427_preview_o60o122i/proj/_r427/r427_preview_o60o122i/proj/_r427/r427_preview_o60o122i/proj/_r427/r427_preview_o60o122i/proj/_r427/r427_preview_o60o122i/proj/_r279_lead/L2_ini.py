import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
for fn in [0x528a10,0x528660,0x5257c0,0x526b00,0x526810,0x4a1db0,0x4a1d50,0x4a1ca0,0x734e60]:
    print(f"\n##### {fn:#x}")
    n=0
    for i in M.disasm(rd(fn,0x140),fn):
        line=f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}"
        print(line)
        n+=1
        if i.mnemonic.startswith('ret') and n>3: break
        if n>40: break
