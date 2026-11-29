# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
P=print
def inTable(a):
    return [k for k in range(3944) if dw(0x812004+4*k)==a]
for a in (0x753a30,0x753ab0,0x429200,0x4e7ce0,0x4e7de0,0x40d190,0x40d1b0,0x4f4220,0x565090):
    P("  %08x in ctor table idx=%s"%(a, inTable(a) or "no"))
P("\n decodes:")
for a,n in ((0x753a2a,0x1c),(0x753aaa,0x1c),(0x4e7de0,0x10),(0x4e7dc0,0x24)):
    o=r2o(a); P("  --- %08x"%a)
    for ins in md.disasm(RAW[o:o+n],a):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str))
P("\n C4 pattern audit recap: total c7-05-c3 =",RAW[T['rawptr']:T['rawptr']+T['rawsize']].count(b'\xc7\x05'))
