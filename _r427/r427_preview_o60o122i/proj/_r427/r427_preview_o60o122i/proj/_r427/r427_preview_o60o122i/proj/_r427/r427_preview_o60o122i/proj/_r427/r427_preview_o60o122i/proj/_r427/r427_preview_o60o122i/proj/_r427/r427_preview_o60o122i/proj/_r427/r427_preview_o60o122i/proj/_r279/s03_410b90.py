import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
print("=== 0x410b90 ===")
for i in M.disasm(rd(0x410b90,0x60),0x410b90):
    print(f"  {i.address:#x} {i.bytes.hex():18s} {i.mnemonic} {i.op_str}")
    if i.mnemonic.startswith('ret'): break
print("\n=== strings ===")
for a in [0x817854,0x81784c,0x817830,0x817828]:
    print(hex(a), rd(a,16))
print("\n=== 0x4101f0 (base 4-write ctor) ===")
for i in M.disasm(rd(0x4101f0,0x30),0x4101f0):
    print(f"  {i.address:#x} {i.bytes.hex():18s} {i.mnemonic} {i.op_str}")
    if i.mnemonic.startswith('ret'): break
