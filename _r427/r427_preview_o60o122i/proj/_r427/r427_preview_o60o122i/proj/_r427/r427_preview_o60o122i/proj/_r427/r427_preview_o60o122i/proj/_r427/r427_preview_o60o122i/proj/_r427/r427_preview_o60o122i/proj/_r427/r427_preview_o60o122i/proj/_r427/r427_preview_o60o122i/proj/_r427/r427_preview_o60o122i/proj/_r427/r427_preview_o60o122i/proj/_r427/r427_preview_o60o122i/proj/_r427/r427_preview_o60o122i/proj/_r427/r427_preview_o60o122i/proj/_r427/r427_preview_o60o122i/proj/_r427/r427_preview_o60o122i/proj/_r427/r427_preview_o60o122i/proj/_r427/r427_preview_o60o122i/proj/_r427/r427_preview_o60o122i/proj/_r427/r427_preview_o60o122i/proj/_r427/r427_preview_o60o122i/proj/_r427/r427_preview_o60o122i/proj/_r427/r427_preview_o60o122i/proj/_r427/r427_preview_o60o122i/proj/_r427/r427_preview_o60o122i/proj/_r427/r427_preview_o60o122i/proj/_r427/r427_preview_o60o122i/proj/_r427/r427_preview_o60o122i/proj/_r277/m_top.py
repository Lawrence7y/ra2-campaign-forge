# m_top.py -- R277 M: top of the XYR chain + GUID/string offsets + host emptiness proof
import struct, pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
def load(p):
    pe=pefile.PE(p,fast_load=True); d=open(p,'rb').read(); ib=pe.OPTIONAL_HEADER.ImageBase
    secs=[(s.Name.rstrip(b'\0').decode('latin1'), ib+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
    return pe,d,ib,secs
def vao(secs,va):
    for nm,b,vsz,raw,rsz in secs:
        if b<=va<b+min(vsz,rsz): return raw+(va-b)
def ova(secs,off):
    for nm,b,vsz,raw,rsz in secs:
        if raw<=off<raw+rsz: return b+(off-raw)
def code(secs,d,a,b,tag=''):
    print("\n--- %08x..%08x %s ---"%(a,b,tag))
    for i in md.disasm(d[vao(secs,a):vao(secs,a)+(b-a)],a): print("   %08x: %-7s %s"%(i.address,i.mnemonic,i.op_str))
pe,d,ib,secs=load("ra2bench/XYR.dll")
code(secs,d,0x1000bb90,0x1000bbb0,"caller fn head")
# callers of 0x1000bb90
t=[s for s in secs if s[0]=='.text'][0]; lo,hi=t[3],t[3]+min(t[2],t[4])
for tgt in (0x1000bb90,):
    hits=[]
    for off in range(lo,hi,0x10000):
        for a,sz,mn,ops in md.disasm_lite(d[off:min(off+0x10000,hi)],ova(secs,off)):
            if '%08x'%tgt in ops: hits.append((a,mn,ops))
    print("\n  callers of %08x: %d %s"%(tgt,len(hits),[(hex(a),m,o) for a,m,o in hits[:10]]))
# .rdata template
off=vao(secs,0x1003f3c8); blob=d[off:off+0x40]
print("\n.rdata template @0x1003f3c8:")
print("  +0x00 GUID  = %s  (dwords %s)"%(blob[:16].hex(),["%08x"%x for x in struct.unpack('<4I',blob[:16])]))
print("  +0x10 pad   = %s"%blob[16:32].hex())
print("  +0x20 name  = %r"%blob[32:40])
peY,xd,xib,xs=load("ra2bench/xwis.dll")
xo=vao(xs,0x10057478); print("\nxwis template @0x10057478: %s  name=%r"%(xd[xo:xo+0x20].hex(), xd[xo+0x20:xo+0x28]))
