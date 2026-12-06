import struct,collections
from lib import *
D=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); D.detail=True
def rd32(va):
    b=rd(va,4); return struct.unpack("<I",b)[0] if len(b)==4 else None
HS=[int(x.split("\t")[0],16) for x in open("_r287b/handlers.txt").read().split("\n") if x.strip()]
print("handlers:",len(HS))
print("== entry anchoring (decode from va-1..va-6 must not cover va) ==")
for h in HS:
    cover=False; who=None
    for back in range(1,7):
        s=h-back; b=rd(s,16)
        if not b: continue
        for i in D.disasm(b,s):
            if i.address<i.address+i.size and i.address+i.size>h: cover=True; who=(s,i.mnemonic,i.op_str,i.size)
            break
    prev=rd(h-8,8)
    print("%08x covered_from_back=%s prevbytes=%s"%(h,who," ".join("%02x"%x for x in prev)))
print()
print("== helper targets quick facts ==")
for t in (0x6abac0,0x6a6a00,0x6d6190,0x6d6590,0x6d6070,0x578080,0x4a91b0,0x6a7590,0x647040,0x5d3ba0,0x731a10,0x5275c0,0x81bfe0):
    b=rd(t,16)
    print("%08x sec=%-7s bytes=%s"%(t,sec_of(t)," ".join("%02x"%x for x in b)))
