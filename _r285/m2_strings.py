#!/usr/bin/env python3
import capstone,pefile,struct,hashlib
BIN='ra2bench/gamemd.exe'; b=open(BIN,'rb').read(); pe=pefile.PE(BIN); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def s(va,n=0x80):
    r=b[off(va):off(va)+n].split(b'\x00')[0]
    return r.decode('latin1')
for va in (0x827b88,0x827b80,0x827b60,0x827b90,0x827b70):
    print(hex(va),'|'+s(va,0x100)+'|')
print('--- raw hexdump 0x827b40..0x827bc0')
o=off(0x827b40)
for k in range(0,0x80,16):
    print(hex(0x827b40+k), b[o+k:o+k+16].hex(' '), ''.join(chr(c) if 32<=c<127 else '.' for c in b[o+k:o+k+16]))
