# o_reach.py -- R277 O: how is 0x1000bb90 reached? dword references image-wide + DllMain chain dump
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
p="ra2bench/XYR.dll"; pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def vao(va):
    for nm,b,vsz,raw,rsz in secs:
        if b<=va<b+min(vsz,rsz): return raw+(va-b)
def ova(off):
    for nm,b,vsz,raw,rsz in secs:
        if raw<=off<raw+rsz: return b+(off-raw)
for tgt in (0x1000bb90,0x10025fc0,0x100253e0,0x10025c80,0x1003f3c8):
    pat=struct.pack('<I',tgt)
    occ=[(i,ova(i)) for i in range(len(d)-3) if d[i:i+4]==pat]
    print("dword %08x : %d  %s"%(tgt,len(occ),[(hex(o),hex(v) if v else None) for o,v in occ[:8]]))
# DllMain reason==1 callee
def code(a,b,tag):
    print("\n--- %08x..%08x %s ---"%(a,b,tag))
    for i in md.disasm(d[vao(a):vao(a)+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
code(0x10031b76,0x10031c40,"DllMain reason==1")
