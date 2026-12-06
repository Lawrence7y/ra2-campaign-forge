# k_helper.py -- R277 K: 0x1002ae00 identity + error-code table + byte-level tag check
import pefile,struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
def vao(va):
    for s in pe.sections:
        b=ib+s.VirtualAddress
        if b<=va<b+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-b)
def iat(slot):
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for i in e.imports:
            if ib+i.address==slot: return e.dll.decode()+"!"+(i.name.decode() if i.name else "ord")
def code(a,b,tag=''):
    print("\n--- %08x..%08x %s ---"%(a,b,tag))
    for i in md.disasm(d[vao(a):vao(a)+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
code(0x1002ae00,0x1002ae50,"helper")
for slot in (0x1003f098,0x1003f058,0x1003f0bc,0x1003f0c0):
    print("  IAT %08x = %s"%(slot,iat(slot)))
# host byte-level check: tag is ASCII
for q in ("ra2bench/gamemd.exe","ra2bench/game.exe"):
    b=open(q,'rb').read(); e=struct.unpack_from('<I',b,0x3c)[0]; soh=struct.unpack_from('<H',b,e+20)[0]; st=e+24+soh
    for i in range(struct.unpack_from('<H',b,e+6)[0]):
        o=st+i*40
        if b[o:o+8].rstrip(b'\0')==b'.detour':
            raw=struct.unpack_from('<I',b,o+20)[0]; vsz=struct.unpack_from('<I',b,o+8)[0]
            desc=struct.unpack_from('<16I',b,raw)
            print("\n%s .detour raw=%06x vsz=%x"%(q,raw,vsz))
            print("   [+4] bytes=%s  printable=%s"%(desc[1].to_bytes(4,'little'), all(32<=c<127 for c in desc[1].to_bytes(4,'little')[:3])))
            print("   [8]=%x [c]=%x equal=%s -> record span %d bytes"%(
                desc[2],desc[3],desc[2]==desc[3],(desc[3]-desc[2]) if desc[3]>=desc[2] else -1))
            print("   guid 16B present? %s"%('2ed7a3ff' in b.hex()))
