import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
print("=== 0x410800 body (ATC ctor) 0x180 bytes ===")
for i in M.disasm(rd(0x410800,0x180),0x410800):
    print(f"  {i.address:#x} {i.bytes.hex():16s} {i.mnemonic} {i.op_str}")
print("\n=== 0xa8e968 globals ===")
for a in [0xa8e968,0xa8e96c,0xa8e970,0xa8e974,0xa8e978,0xa8e97c]:
    print(hex(a), u32(a))
print("\n=== sec check ===")
print(sec_of(0xa8e968))
