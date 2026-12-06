# j_payload.py -- R277 J: full body of 0x10026000 (0x678 marker + VirtualProtect stage) and 0x10026190 identity
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vao(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-b)
def code(a,b,tag=''):
    print("\n--- %08x..%08x %s ---"%(a,b,tag))
    for i in md.disasm(d[vao(a):vao(a)+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
code(0x1002605c,0x10026190,"0x10026000 body part 2")
code(0x10026190,0x100261b0,"0x10026190")
# 0x678 comparisons anywhere
import struct
for q in ("ra2bench/XYR.dll","ra2bench/xwis.dll","ra2bench/gamemd.exe","ra2bench/game.exe"):
    b=open(q,'rb').read()
    pat=struct.pack('<I',0x678)
    occ=[i for i in range(len(b)-3) if b[i:i+4]==pat]
    print("%-22s 0x678-as-dword occurrences=%d %s"%(q,len(occ),[hex(x) for x in occ[:8]]))
