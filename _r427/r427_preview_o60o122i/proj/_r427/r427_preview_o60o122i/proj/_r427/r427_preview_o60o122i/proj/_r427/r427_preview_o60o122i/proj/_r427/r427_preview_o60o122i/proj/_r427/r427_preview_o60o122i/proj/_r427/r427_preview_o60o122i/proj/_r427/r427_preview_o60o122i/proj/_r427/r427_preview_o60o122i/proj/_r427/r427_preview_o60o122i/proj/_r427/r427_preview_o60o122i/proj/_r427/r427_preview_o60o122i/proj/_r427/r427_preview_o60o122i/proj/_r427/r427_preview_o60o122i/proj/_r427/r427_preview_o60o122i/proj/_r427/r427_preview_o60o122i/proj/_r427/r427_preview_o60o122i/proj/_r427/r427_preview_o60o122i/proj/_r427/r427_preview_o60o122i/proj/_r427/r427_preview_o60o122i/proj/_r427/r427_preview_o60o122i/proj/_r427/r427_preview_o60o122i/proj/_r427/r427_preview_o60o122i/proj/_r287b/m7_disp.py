import struct
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
def s(va,n=64):
    o=r2o(va); 
    if o is None: return None
    e=DATA.find(b"\0",o); return DATA[o:min(e,o+n)].decode('latin1')
for a in (0x82794c,0x8278c0,0x8279c4,0x8279d8,0x825fb8):
    print("%08x -> %r"%(a,s(a,80)))
print()
print("== dispatcher 0x6d0680 body (0x6d0680..0x6d09c0) ==")
for ins in D.disasm(rd(0x6d0680,0x340),0x6d0680):
    print("%08x: %-22s %s %s"%(ins.address," ".join("%02x"%b for b in ins.bytes),ins.mnemonic,ins.op_str))
