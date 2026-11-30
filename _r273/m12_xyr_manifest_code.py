import struct
from capstone import *
d=open('ra2bench/XYR.dll','rb').read()
secs=[('.text',0x10001000,0x3d618,0x400,0x3d800)]
def r2o(va):
    for n,v0,vs,pr,rs in secs:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False

for rva in (0x24e83,0x250fd):
    va=0x10000000+rva
    o=r2o(va)-0x40   # back up 0x40 bytes
    start=va-0x40
    print("\n== around RVA %#x (VA %#x) =="%(rva,va))
    code=d[o:o+0x140]
    for i in md.disasm_lite(code,start):
        pass
    # print with marker
    for (addr,size,mn,op) in md.disasm_lite(code,start):
        mark='  <<<' if abs(addr-rva)<8 else ''
        print("  %#010x: %-8s %s%s"%(addr,mn,op,mark))
