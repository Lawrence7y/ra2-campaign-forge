#!/usr/bin/env python3
# R284 m05: which vtables host the 14 addresses; full slot dump of the 38 command vtables.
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
# all vtable entries: scan .rdata dwords that equal target, with preceding dword being .text
print("=== vtable hosting for 14 targets ===")
for t in TARGETS:
    hosts=[]
    rstart=va2off(0x7e1000); rend=va2off(0x812000)
    for off in range(rstart,rend-4,4):
        if struct.unpack_from('<I',d,off)[0]==t:
            va=0x7e1000+(off-rstart)
            # walk back to vtable start: sequence of .text dwords
            base=va
            while True:
                p=base-4
                v=dw(p)
                if v is not None and sec(v)=='.text': base=p
                else: break
            # forward
            end=va
            while True:
                v=dw(end+4)
                if v is not None and sec(v)=='.text': end=end+4
                else: break
            hosts.append((va,base,(va-base)//4,rtti(base),(end-base)//4+1))
    print(" %08x hosts %d %s"%(t,len(hosts),hosts if hosts else ""))
print("=== 38 command vtables slot dump ===")
VTS=[0x7ebe14,0x7ebdec,0x7ebdc4,0x7ebd9c,0x7ebd74,0x7ebd4c,0x7ebd24,0x7ebcfc,0x7ebcd4,0x7ebcac,0x7ebc84,0x7ebc5c,0x7ebc34,0x7ebc0c,0x7ebbe4,0x7ebbbc,0x7ebb94,0x7ebb6c,0x7ebb44,0x7ebb1c,0x7ebaf4,0x7ebacc,0x7ebaa4,0x7eba7c,0x7eba54,0x7eba2c,0x7eba04,0x7eb9dc,0x7eb9b4,0x7eb98c,0x7eb964,0x7eb93c,0x7eb914,0x7eb8ec,0x7eb8c4,0x7eb89c,0x7eb874,0x7eb84c,0x7ebe3c]
for vt in VTS:
    n=0; sl=[]
    while sec(dw(vt+4*n))=='.text':
        sl.append(dw(vt+4*n)); n+=1
    print(" vt %08x nslots=%2d %-42s %s"%(vt,n,rtti(vt)," ".join("%08x"%s for s in sl)))
