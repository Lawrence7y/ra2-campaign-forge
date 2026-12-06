import hashlib,struct
from pathlib import Path
data=Path('ra2bench/gamemd.exe').read_bytes()
IB=0x400000
# .text VA 0x401000 raw 0x1000 => VA-raw = 0x400000
def off(va): return va-IB
def rd(va,n): return data[off(va):off(va)+n]
# direct E8 calls + cleanups for 11 sites (from recompute2)
sites=[0x7C9549,0x7C9660,0x7CC8DA,0x7CDDDB,0x7CDE0C,0x7CE014,0x7CE02C,0x7D0FCF,0x7D1013,0x7D48B1,0x7D5EDC]
def asm_window(va0,va1):
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
    # align at known instruction boundary: use va0 from anchors
    return [(hex(i.address),i.mnemonic,i.op_str,i.bytes.hex()) for i in md.disasm(rd(va0,va1-va0),va0)]
# verify cleanup byte patterns at exact addresses from cards
for va,exp in [(0x7C9556,'83c40c'),(0x7C966A,'83c40c'),(0x7CC8E5,'83c40c'),(0x7CDE14,'83c420'),(0x7CE019,'83c40c'),(0x7CE031,'83c40c'),(0x7D0FDD,'83c414'),(0x7D1021,'83c414'),(0x7D48B6,'83c40c'),(0x7D5EE1,'83c40c')]:
    b=rd(va,3).hex()
    print(f'cleanup {hex(va)} bytes={b} expected={exp} match={b==exp}')
# decode 0x7D0FCF..0x7D1025 with known boundary 0x7D0FCF
print('--- 0x7D0FCF..0x7D1025 ---')
for t in asm_window(0x7D0FCF,0x7D1025): print(t)
# count push within caller window using exact alignment seeded at call addresses
print('--- push/cleanup summary via seeded decode ---')
for va in sites:
    start=va-0x30
    ins=asm_window(start,va+0x20)
    pushes=[(a,o) for a,m,o,b in ins if m=='push']
    cleans=[(a,o) for a,m,o,b in ins if m=='add' and o.startswith('esp,')]
    print(hex(va),'push',pushes,'clean',cleans)
