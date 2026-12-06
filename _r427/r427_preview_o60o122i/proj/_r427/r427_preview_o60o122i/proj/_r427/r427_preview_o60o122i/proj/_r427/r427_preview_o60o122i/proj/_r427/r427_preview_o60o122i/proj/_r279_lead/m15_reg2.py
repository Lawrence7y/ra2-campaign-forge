import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
print("=== 0x410990..0x410a60 region (second registration site) ===")
for i in M.disasm(rd(0x410990,0xd0),0x410990):
    print(f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}")
