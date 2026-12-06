# p_final.py -- R277 P: exact deeper-stage body, error ladder, magic census, DllMain-shaped pair
import struct, glob, os, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    return pe,d,ib
def vao(pe,d,ib,va):
    for s in pe.sections:
        bv=ib+s.VirtualAddress
        if bv<=va<bv+min(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+(va-bv)
def code(pe,d,ib,a,b,tag):
    print("\n--- %08x..%08x  %s ---"%(a,b,tag))
    for i in md.disasm(d[vao(pe,d,ib,a):vao(pe,d,ib,a)+(b-a)],a):
        print("   %08x: %-8s %-32s [%s]"%(i.address,i.mnemonic,i.op_str,i.bytes.hex()))
pe,d,ib=load("ra2bench/XYR.dll")
code(pe,d,ib,0x10026033,0x10026070,"deeper stage: VirtualProtect stage 1")
code(pe,d,ib,0x10025d24,0x10025d50,"entry-span bounds computation")
code(pe,d,ib,0x10025d42,0x10025d4e,"loop head + empty-span exit")
print("\n[error ladder] SetLastError immediates in the reader chain")
for a,b in ((0x10025d03,0x10025d1f),(0x10025abe,0x10025af0),(0x10025f03,0x10025f1e),(0x10025976,0x10025990)):
    o=vao(pe,d,ib,a)
    for i in md.disasm(d[o:o+(b-a)],a):
        if i.mnemonic=='push' and '0x' in i.op_str: print("   %08x push %s"%(i.address,i.op_str))
print("\n[magic census] dword 0x727444 across ra2bench PEs")
for p in sorted(glob.glob("ra2bench/*.exe"))+sorted(glob.glob("ra2bench/*.dll")):
    b=open(p,'rb').read()
    if b[:2]!=b'MZ': continue
    n=b.count(struct.pack('<I',0x727444))
    ds=b.count(b'.detour\0'); hx=b.count(bytes.fromhex('ffa3d72e39338d4a805cd498153fc28f'))
    if n or ds or hx: print("   %-24s magic=%d  '.detour'str=%d  guid16=%d"%(p,n,ds,hx))
print("\n[DllMain-shaped pair in XYR]")
code(pe,d,ib,0x1000bb90,0x1000bba9,"second DllMain-shaped")
print("   entry point 0x1002aca5 body already dumped; its CRT target 0x1002acc8:")
code(pe,d,ib,0x1002acc8,0x1002ace0,"CRT DllMain")
