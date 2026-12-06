# l_iat.py -- R277 L: correct IAT slot resolution + exact instruction bytes + 0x678 census
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def imap(p):
    pe=pefile.PE(p); m={}
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for i in e.imports:
            m[i.address]=e.dll.decode()+"!"+(i.name.decode() if i.name else "ord%d"%i.ordinal)
    return m,pe
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll"):
    m,pe=imap(p)
    print("==",p)
    for slot in (0x1003f098,0x1003f09c,0x1003f0bc,0x1003f0c0,0x1003f058,0x10057080):
        if slot in m: print("   %08x = %s"%(slot,m[slot]))
# exact bytes around the 4-arg call
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vao(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-b)
print("\n-- exact 0x10026040..0x10026070 --")
for i in md.disasm(d[vao(0x10026040):vao(0x10026040)+0x30],0x10026040):
    print("   %08x: %-7s %s   [%s]"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
print("\n-- 0x678 as dword per module --")
for q in ("ra2bench/XYR.dll","ra2bench/xwis.dll","ra2bench/gamemd.exe","ra2bench/game.exe","ra2bench/xwis0.dll"):
    b=open(q,'rb').read(); pat=struct.pack('<I',0x678)
    occ=[i for i in range(len(b)-3) if b[i:i+4]==pat]
    print("   %-22s n=%d %s"%(q,len(occ),[hex(x) for x in occ[:10]]))
