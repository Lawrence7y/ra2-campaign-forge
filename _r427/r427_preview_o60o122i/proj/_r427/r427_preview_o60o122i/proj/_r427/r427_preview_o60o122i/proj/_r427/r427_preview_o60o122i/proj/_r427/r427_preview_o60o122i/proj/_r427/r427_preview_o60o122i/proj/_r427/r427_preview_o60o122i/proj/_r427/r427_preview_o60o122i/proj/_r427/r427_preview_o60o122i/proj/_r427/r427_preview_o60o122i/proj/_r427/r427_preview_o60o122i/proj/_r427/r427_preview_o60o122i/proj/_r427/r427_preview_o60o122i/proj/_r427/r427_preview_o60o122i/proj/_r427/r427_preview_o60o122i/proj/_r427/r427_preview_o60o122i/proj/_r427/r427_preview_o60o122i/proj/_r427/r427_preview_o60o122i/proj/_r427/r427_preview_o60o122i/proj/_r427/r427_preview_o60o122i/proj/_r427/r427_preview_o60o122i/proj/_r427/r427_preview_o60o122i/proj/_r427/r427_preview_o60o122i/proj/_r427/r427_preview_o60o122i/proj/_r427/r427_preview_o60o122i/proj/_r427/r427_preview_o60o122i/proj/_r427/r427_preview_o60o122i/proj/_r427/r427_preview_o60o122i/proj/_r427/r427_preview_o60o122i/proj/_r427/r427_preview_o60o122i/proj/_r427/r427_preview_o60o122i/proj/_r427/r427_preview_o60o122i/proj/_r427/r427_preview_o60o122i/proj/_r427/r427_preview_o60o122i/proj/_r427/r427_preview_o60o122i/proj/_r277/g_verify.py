# g_verify.py -- R277 G: IAT slot identity + GUID constant + hosts' desc-vs-DD[1] + xwis refs
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    return pe,d,ib,secs
def iat_name(pe,ib,slot):
    for e in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in e.imports:
            if ib+imp.address-ib == slot or imp.address==slot:
                return e.dll.decode()+"!"+(imp.name.decode() if imp.name else "ord%d"%imp.ordinal)
    return None
pe,d,ib,secs=load("ra2bench/XYR.dll")
print("== XYR IAT slots referenced by the .detour chain ==")
for slot in (0x1003f0bc,0x1003f0c0,0x1003f058,0x1003f09c):
    print("   %08x -> %s"%(slot, iat_name(pe,ib,slot)))
pe2,d2,ib2,secs2=load("ra2bench/xwis.dll")
print("== xwis IAT slots in its tag readers ==")
for slot in (0x1003f058,):
    print("   %08x -> %s"%(slot, iat_name(pe2,ib2,slot)))
# GUID constant at 0x1003f3c8 in XYR, and xwis counterpart near its .detour string
def sec_of(secs,va):
    for nm,b,vsz,raw,rsz in secs:
        if b<=va<b+min(vsz,rsz): return nm, raw+(va-b)
    return None,None
nm,off=sec_of(secs,0x1003f3c8)
blob=d[off:off+0x40]
print("\n== XYR .rdata 0x1003f3c8 (%s off %06x) =="%(nm,off))
print("   bytes:",blob.hex())
print("   dwords:",["%08x"%x for x in struct.unpack('<16I',blob)])
# search that 16-byte GUID in both hosts and in xyr itself
guid=blob[:16]
for t in ("ra2bench/gamemd.exe","ra2bench/game.exe","ra2bench/XYR.dll","ra2bench/xwis.dll"):
    b=open(t,'rb').read()
    print("   guid16 occurrences in %-20s : %d %s"%(t,b.count(guid),[hex(i) for i in range(len(b)) if b.startswith(guid,i)][:4]))
    print("      first8 occurrences:",b.count(guid[:8]), " last8:", b.count(guid[8:16]))
# .detour parse of both hosts: desc fields vs DD[1]
for p in ("ra2bench/gamemd.exe","ra2bench/game.exe"):
    pex=pefile.PE(p); bx=open(p,'rb').read(); ibx=pex.OPTIONAL_HEADER.ImageBase
    dd1=pex.OPTIONAL_HEADER.DATA_DIRECTORY[1]
    secx=[s for s in pex.sections if s.Name.rstrip(b'\0')==b'.detour'][0]
    offx=secx.PointerToRawData
    desc=struct.unpack_from('<16I',bx,offx)
    print("\n== %s =="%p)
    print("   desc[0..3] = %08x %08x %08x %08x ; tag bytes %s"%(desc[0],desc[1],desc[2],desc[3],bx[offx+4:offx+8]))
    print("   DD[1] RVA=%08x -> in-section off %08x ; desc[2]==that? %s ; desc[2]==desc[3]? %s"%(
        dd1.VirtualAddress, dd1.VirtualAddress-secx.VirtualAddress,
        desc[2]==dd1.VirtualAddress-secx.VirtualAddress, desc[2]==desc[3]))
    print("   desc[0]==0x40 (code size check)? %s"%(desc[0]==0x40))
# xwis: refs to its .detour string and to its readers
print("\n== xwis .text refs ==")
t=[s for s in secs2 if s[0]=='.text'][0]; lo,hi=t[3],t[3]+min(t[2],t[4])
import re
strva=0x10057498
hits={}
for off in range(lo,hi,0x10000):
    chunk=d2[off:min(off+0x10000,hi)]; base=ib2+t[1]+(off-t[3])
    for a,sz,mn,ops in md.disasm_lite(chunk,base):
        for tgt in (strva,0x10033c30,0x10033ead,0x10033d00):
            if '%08x'%tgt in ops: hits.setdefault(tgt,[]).append((a,mn,ops))
for k in (strva,0x10033c30,0x10033ead,0x10033d00):
    print("   refs %08x = %d %s"%(k,len(hits.get(k,[])),[(hex(a),m,o) for a,m,o in hits.get(k,[])[:6]]))
