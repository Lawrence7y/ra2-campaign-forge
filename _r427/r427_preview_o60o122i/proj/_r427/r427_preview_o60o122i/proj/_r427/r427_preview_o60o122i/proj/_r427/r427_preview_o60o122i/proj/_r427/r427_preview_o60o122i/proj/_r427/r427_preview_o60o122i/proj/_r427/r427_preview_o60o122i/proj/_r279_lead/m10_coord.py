import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
print("=== 0x4100f0..0x410170 ===")
for i in M.disasm(rd(0x4100f0,0x80),0x4100f0):
    print(f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}")
print("\n=== 0x887680..0x8876a0 raw presence ===")
print(' rd(0x887680,4) =',rd(0x887680,4))
print("=== writers of 0x887680 in insn.tsv (already 6 total, 3 writes) ===")
