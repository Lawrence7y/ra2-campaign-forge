# q_cfg.py -- R277 Q: 配置器.exe holds the magic but no '.detour' string -- generator candidate
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/配置器.exe"
pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
print("== %s size=%d ib=%08x ep=%08x"%(p,len(d),ib,ib+pe.OPTIONAL_HEADER.AddressOfEntryPoint))
for s in pe.sections:
    print("   %-9s VA=%08x vsz=%08x raw=%06x rsz=%06x"%(s.Name.rstrip(b'\0').decode('latin1'),ib+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData))
def vao(va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
def ova(off):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData: return bv+(off-s.PointerToRawData)
mag=[i for i in range(len(d)-3) if d[i:i+4]==struct.pack('<I',0x727444)]
print("\n magic occurrences:",[hex(x) for x in mag])
for o in mag: print("   VA %08x ctx %s"%(ova(o),d[o-16:o+16].hex()))
# .detour-ish strings
for kw in (b'.detour',b'detour',b'Dtr',b'VirtualProtect',b'AddSection',b'IMAGE_SECTION'):
    c=d.count(kw)
    if c: print("   %-16s count=%d first=%s"%(kw.decode(),c,[hex(i) for i in range(len(d)) if d.startswith(kw,i)][:4]))
# disasm around magic
for o in mag:
    va=ova(o)
    start=va-0x20
    print("\n--- disasm %08x..%08x ---"%(start,va+0x20))
    for i in md.disasm(d[vao(start):vao(start)+0x40],start):
        m='   <== magic' if i.address<=va<i.address+6 else ''
        print("   %08x: %-8s %-30s [%s]%s"%(i.address,i.mnemonic,i.op_str,i.bytes.hex(),m))
# imports
print("\n imports:",sorted({e.dll.decode().lower() for e in pe.DIRECTORY_ENTRY_IMPORT}))
names=sorted({(i.name or b'').decode().lower() for e in pe.DIRECTORY_ENTRY_IMPORT for i in e.imports})
print(" fileio/api of interest:",[n for n in names if any(k in n for k in ('createfile','writefile','setfilepointer','setendoffile','virtualprotect','writeprocess','createremotethread'))])
