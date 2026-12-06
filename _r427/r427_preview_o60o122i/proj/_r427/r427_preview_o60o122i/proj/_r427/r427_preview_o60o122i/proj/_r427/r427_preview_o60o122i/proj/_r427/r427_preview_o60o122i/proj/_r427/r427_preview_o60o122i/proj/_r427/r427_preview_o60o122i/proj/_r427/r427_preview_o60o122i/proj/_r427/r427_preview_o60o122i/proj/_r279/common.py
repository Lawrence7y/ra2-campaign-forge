# Shared reader with correct raw-backed bounds (R275). .data vsize 0x367be4 > raw 0x6c000,
# so VAs past the raw-backed end must NOT be read (they would alias .rsrc raw bytes).
import struct
IMG='ra2bench/gamemd.exe'
B=open(IMG,'rb').read()
SECS=[('.text',0x401000,0x3df38d,0x1000,0x3e0000),('.rdata',0x7e1000,0x30074,0x3e1000,0x31000),
      ('.data',0x812000,0x367be4,0x412000,0x6c000),('.rsrc',0xb7a000,0x18128,0x47e000,0x19000),
      ('.detour',0xb93000,0x2718,0x497000,0x3000)]
TIVFT=0x7f9594
def sec_of(va):
    """returns (name, fileoffset) only if va is raw-backed; else (None,None)."""
    for nm,base,vsz,raw,rsz in SECS:
        if base<=va<base+vsz:
            d=va-base
            if d>=rsz: return nm,None      # in virtual tail, not backed by file
            o=raw+d
            return nm,o if o+1<=len(B) else (nm,None)
    return None,None
def dw(va):
    nm,o=sec_of(va)
    if o is None or o+4>len(B): return None
    return struct.unpack_from('<I',B,o)[0]
def raw_span(nm):
    for n,base,vsz,raw,rsz in SECS:
        if n==nm: return base,min(vsz,rsz)
