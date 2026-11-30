#!/usr/bin/env python3
# R272 m11: reproduce R271's claim "表外 24 处 dword 指向 17 个构造项，其中
# .rdata 0x7e10d0..0x7e1354（162 指针含 5）、0x7e1394..0x7e1510（96 含 2）、
# 0x80f2f0..0x80f574、0x80f5b4..0x80f730 为 C++ 虚表块" and classify every hit by
# region, so the retraction is exact.
# Also verify the four candidate blocks are all IMPORT-BY-NAME blobs:
# for each region, decode every dword as RVA -> hint/name and report printable ratio.
import struct, collections
import pefile
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
secs=[(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
       s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: o=pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def secof(va):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs: return nm
    return None
entries=list(struct.unpack('<3944I', rd(0x812004,3944*4)))
idx={v:i for i,v in enumerate(entries)}
print('# A. R271 claim reproduction: OUT-OF-TABLE dwords whose value is a ctor entry')
# scan whole file-backed image, 4-byte aligned, excluding the ctor table itself
hits=[]
for nm,v,vs,rs,pr in secs:
    for a in range(v, v+rs-3, 4):
        if 0x812000 <= a < 0x815da8: continue
        x=u32(a)
        if x in idx: hits.append((a, idx[x], x))
print('   total hits=%d  distinct ctor items=%d'%(len(hits),len(set(h[1] for h in hits))))
REG=[('IAT-KERNEL32 folds',0x7e10d0,0x7e1358),('IAT-USER32 folds',0x7e1394,0x7e1514),
     ('shadow-A',0x80f2f0,0x80f578),('shadow-B',0x80f5b4,0x80f734)]
def region(a):
    for nm,lo,hi in REG:
        if lo<=a<hi: return nm
    return None
cnt=collections.Counter(region(h[0]) or secof(h[0]) for h in hits)
print('   by region:',dict(cnt))
inreg=[h for h in hits if region(h[0])]
print('   hits inside the four import-name regions: %d (items %d)'%
      (len(inreg),len(set(h[1] for h in inreg))))
out=[h for h in hits if not region(h[0])]
print('   hits OUTSIDE those regions: %d (items %d) -> these survive the retraction'%
      (len(out),len(set(h[1] for h in out))))
for h in out: print('     %08x ctor_idx=%4d val=%08x sec=%s'%(h[0],h[1],h[2],secof(h[0])))

print('# B. decode each of the four regions as RVA -> hint/name')
def decode(lo,hi,label):
    n=ok=0; names=[]
    for a in range(lo,hi,4):
        v=u32(a); n+=1
        hn=v+IB if v else 0
        b=rd(hn,64)
        if len(b)<4: continue
        hint=struct.unpack('<H',b[:2])[0]
        s=b[2:].split(b'\x00')[0]
        if len(s)>=3 and all(32<=c<127 for c in s):
            ok+=1; names.append(s.decode('latin1'))
    print('   %-18s dwords=%3d printable-hint/name=%3d  first=%s last=%s'%
          (label,n,ok,names[0] if names else '-',names[-1] if names else '-'))
    return ok,n
tot=0; totok=0
for label,lo,hi in REG:
    o,n=decode(lo,hi,label); totok+=o; tot+=n
print('   TOTAL %d/%d = %.1f%%'%(totok,tot,100.0*totok/tot))
print('# C. negative control: two .rdata regions of equal size that are NOT import names')
for lo,hi in ((0x7e1610,0x7e1610+0x1c),(0x7e5b70,0x7e5b70+0x2d0)):
    decode(lo,hi,'ctrl %08x'%lo)
