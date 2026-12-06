import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
print('bytes 0x7d51b1..0x7d51d0:', bytes_at(0x7d51b1,0x20).hex())
print('bytes 0x7d51c0..0x7d51d0:', bytes_at(0x7d51c0,0x11).hex())
print('imm at 0x7d51c6..0x7d51ca:', bytes_at(0x7d51c6,4).hex(), int.from_bytes(bytes_at(0x7d51c6,4),'little',signed=True))
print('0x7d51c4 lea bytes:', bytes_at(0x7d51c4,8).hex())
# callee arg mapping check: 0x7d5178 uses [ebp+8..0x30]
i=L._insn(0x7d5178); print('entry', i.mnemonic, i.op_str)
# verify 0x7d4fcc stack offsets: pushes at entry
for a in (0x7d4fcc,0x7d4fcd,0x7d4fce,0x7d4fd9,0x7d4fe0,0x7d512c):
    i=L._insn(a); print(hex(a), i.mnemonic, i.op_str)
