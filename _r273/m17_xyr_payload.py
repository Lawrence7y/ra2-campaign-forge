import struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read()
IB=0x10000000
secs=[('.text',0x10001000,0x3d618,0x400,0x3d800),('.rdata',0x1003f000,0xc832,0x3dc00,0xca00),
      ('.data',0x1004c000,0x59ec,0x4a600,0x3800),('.tls',0x10052000,0x2,0x4de00,0x200),
      ('.rsrc',0x10053000,0x1e0,0x4e000,0x200),('.reloc',0x10054000,0x32f4,0x4e200,0x3400)]
def r2o(va):
    for n,v0,vs,pr,rs in secs:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32)
print("== 1. exported ?X@@YAXXZ at RVA 0x14d0 (VA 0x100014d0) ==")
o=r2o(IB+0x14d0)
for a,s,m,ops in md.disasm_lite(d[o:o+96],IB+0x14d0): print("   %#010x %-7s %s"%(a,m,ops))
print("\n== 2. is there ANY reference to VA 0x100014d0 inside the DLL? ==")
tgt=IB+0x14d0
pat=struct.pack('<I',tgt)
hits=[hex(i) for i in range(len(d)-3) if d[i:i+4]==pat]
print("   exact dword:",len(hits),hits[:8])
# call rel32 to it: E8 rel where rel = tgt - (insnVA+5)
tb=d[0x400:0x400+0x3d618]
callers=[]
for i in range(len(tb)-4):
    if tb[i]==0xe8:
        rel=struct.unpack_from('<i',tb,i+1)[0]
        ia=0x10001000+i
        if ia+5+rel==tgt: callers.append(hex(ia))
print("   direct E8 call sites:",len(callers),callers[:8])
print("\n== 3. TLS callback @ RVA 0x29060 (VA 0x10029060) ==")
o=r2o(IB+0x29060)
n=0
for a,s,m,ops in md.disasm_lite(d[o:o+0x120],IB+0x29060):
    print("   %#010x %-7s %s"%(a,m,ops)); n+=1
    if n>40: break
print("\n== 4. DllMain @ RVA 0x2aca5 ==")
o=r2o(IB+0x2aca5)
n=0
for a,s,m,ops in md.disasm_lite(d[o:o+0x60],IB+0x2aca5):
    print("   %#010x %-7s %s"%(a,m,ops)); n+=1
    if n>18: break
print("\n== 5. does DllMain call X (0x14d0) or the TLS body? ==")
print("   (see call targets printed above)")
