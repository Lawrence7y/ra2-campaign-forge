#!/usr/bin/env python3
# R284 m06: exact byte-level rel32 xref for the 14 R283 "ctor" candidates + RTTI names of the 5 sibling vtables.
import struct, hashlib
EXE='ra2bench/gamemd.exe'; IB=0x400000
d=open(EXE,'rb').read()
peoff=struct.unpack_from('<I',d,0x3C)[0]
nsec=struct.unpack_from('<H',d,peoff+6)[0]; optsz=struct.unpack_from('<H',d,peoff+20)[0]; opt=peoff+24
secs=[]
for i in range(nsec):
    o=opt+optsz+i*40
    nm=d[o:o+8].rstrip(b'\0').decode(); vsz,va,rsz,roff=struct.unpack_from('<IIII',d,o+8)
    secs.append((nm,va,vsz,roff,rsz))
def va2off(va):
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return roff+(rva-sva)
    return None
def off2va(off):
    for nm,sva,vsz,roff,rsz in secs:
        if roff<=off<roff+rsz: return IB+sva+(off-roff)
    return None
def sec(va):
    if va2off(va) is None: return None
    rva=va-IB
    for nm,sva,vsz,roff,rsz in secs:
        if sva<=rva<sva+max(vsz,rsz): return nm
def dw(va):
    o=va2off(va); return struct.unpack_from('<I',d,o)[0] if o is not None else None
def cstr(va,n=96):
    o=va2off(va)
    if o is None: return None
    return d[o:o+n].split(b'\0')[0].decode('latin1')
def rtti(vt):
    col=dw(vt-4)
    if col is None or sec(col)!='.rdata': return None
    ptd=dw(col+12)
    if not ptd or not sec(ptd+8): return None
    return cstr(ptd+8,64)
print("sha256",hashlib.sha256(d).hexdigest()[:16])
TARGETS=[0x535c00,0x535fc0,0x5360b0,0x5361a0,0x536290,0x537b40,0x537dd0,0x537e70,0x537f10,0x538780,0x5387d0,0x5388a0,0x538980,0x533d20]
print("=== byte-level rel32 xref (E8 call) over whole file ===")
for t in TARGETS:
    hits=[]
    for off in range(len(d)-5):
        b=d[off]
        if b not in (0xE8,0xE9): continue
        rel=struct.unpack_from('<i',d,off+1)[0]
        site_off=off
        site=off2va(site_off)
        if site is None: continue
        if (site+5+rel)&0xFFFFFFFF==t:
            hits.append((site,b))
    print(" %08x E8/E9 sites=%d %s"%(t,len(hits),[ (hex(s),hex(b)) for s,b in hits]))
print("=== RTTI names of sibling vtables 0x7ebe3c/64/8c/b4/dc/0x7ebf04/2c/54/7c ===")
for vt in (0x7ebe3c,0x7ebe64,0x7ebe8c,0x7ebeb4,0x7ebedc,0x7ebf04,0x7ebf2c,0x7ebf54,0x7ebf7c):
    n=0
    while sec(dw(vt+4*n))=='.text': n+=1
    print(" vt %08x nslots=%d %s"%(vt,n,rtti(vt)))
