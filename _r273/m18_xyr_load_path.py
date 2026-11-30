import struct,re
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
for name,rva,lim in [('DllMain reason==1 body',0x31b76,0x100),('TLS-detach helper 0x28c40',0x28c40,0x60)]:
    print("\n== %s @ %#x =="%(name,rva))
    o=r2o(IB+rva); n=0
    for a,s,m,ops in md.disasm_lite(d[o:o+lim],IB+rva):
        print("   %#010x %-8s %s"%(a,m,ops)); n+=1
        if n>=28: break
print("\n== strings used by these regions ==")
for rva in (0x31b76,0x28c40):
    o=r2o(IB+rva)
    win=d[max(0,o-0x800):o+0x800]
    for m in re.finditer(rb'[\x20-\x7e]{6,}',win):
        s=m.group().decode()
        if not re.fullmatch(r'[A-Za-z_?@$0-9]{40,}',s) and re.search(r'[a-z]{3}',s):
            print("   (%#x) %r"%(rva,s))
print("\n== xyr .rsrc type 24 content (manifest) ==")
o=r2o(IB+0x53000)
print("  ",d[o:o+0x100])
