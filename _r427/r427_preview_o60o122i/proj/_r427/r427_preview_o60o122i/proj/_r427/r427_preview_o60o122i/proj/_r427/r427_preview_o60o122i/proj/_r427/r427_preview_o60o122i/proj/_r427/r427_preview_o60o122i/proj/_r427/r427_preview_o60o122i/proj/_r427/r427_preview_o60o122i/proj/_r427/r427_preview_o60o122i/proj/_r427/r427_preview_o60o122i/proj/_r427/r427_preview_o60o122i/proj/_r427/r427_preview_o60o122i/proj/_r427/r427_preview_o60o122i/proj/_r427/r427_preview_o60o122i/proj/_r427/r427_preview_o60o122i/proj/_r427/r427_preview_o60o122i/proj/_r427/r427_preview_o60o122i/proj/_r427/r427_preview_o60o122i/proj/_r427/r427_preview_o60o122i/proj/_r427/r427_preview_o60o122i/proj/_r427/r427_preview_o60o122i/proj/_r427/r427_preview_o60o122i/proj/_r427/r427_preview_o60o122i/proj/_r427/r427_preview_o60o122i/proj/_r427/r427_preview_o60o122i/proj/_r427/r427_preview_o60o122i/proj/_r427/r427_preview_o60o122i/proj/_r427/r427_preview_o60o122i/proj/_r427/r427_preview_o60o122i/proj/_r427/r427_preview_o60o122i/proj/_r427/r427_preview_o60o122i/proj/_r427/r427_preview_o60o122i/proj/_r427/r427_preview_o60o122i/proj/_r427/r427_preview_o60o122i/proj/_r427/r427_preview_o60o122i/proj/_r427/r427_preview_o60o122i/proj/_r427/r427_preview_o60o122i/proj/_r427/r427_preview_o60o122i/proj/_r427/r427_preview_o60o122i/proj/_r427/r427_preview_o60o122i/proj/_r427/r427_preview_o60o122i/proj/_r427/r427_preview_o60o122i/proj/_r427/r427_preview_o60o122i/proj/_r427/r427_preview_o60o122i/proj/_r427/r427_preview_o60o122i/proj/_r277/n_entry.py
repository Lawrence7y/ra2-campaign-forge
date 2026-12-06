# n_entry.py -- R277 N: entry point / TLS / exports census for XYR and xwis
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for p in ("ra2bench/XYR.dll","ra2bench/xwis.dll","ra2bench/xwis0.dll"):
    pe=pefile.PE(p); ib=pe.OPTIONAL_HEADER.ImageBase; b=open(p,'rb').read()
    ep=pe.OPTIONAL_HEADER.AddressOfEntryPoint
    print("==",p," entry VA=%08x"%(ib+ep))
    for i,d in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
        if d.VirtualAddress: print("   DD[%d] RVA=%08x size=%x"%(i,d.VirtualAddress,d.Size))
    if hasattr(pe,'DIRECTORY_ENTRY_TLS'):
        cb=pe.DIRECTORY_ENTRY_TLS.struct.AddressOfCallBacks
        for s in pe.sections:
            bv=ib+s.VirtualAddress
            if bv<=cb<bv+min(s.Misc_VirtualSize,s.SizeOfRawData):
                o=s.PointerToRawData+(cb-bv)
                vals=[v for v in struct.unpack_from('<6I',b,o) if v]
                print("   TLS callback array @%08x -> %s"%(cb,[hex(v) for v in vals]))
    # disasm entry
    def vao(va):
        for s in pe.sections:
            bv=ib+s.VirtualAddress
            if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
    print("   --- entry body ---")
    n=0
    for i in md.disasm(b[vao(ib+ep):vao(ib+ep)+0x80],ib+ep):
        print("      %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str)); n+=1
        if i.mnemonic=='ret' and n>3: break
        if n>25: break
