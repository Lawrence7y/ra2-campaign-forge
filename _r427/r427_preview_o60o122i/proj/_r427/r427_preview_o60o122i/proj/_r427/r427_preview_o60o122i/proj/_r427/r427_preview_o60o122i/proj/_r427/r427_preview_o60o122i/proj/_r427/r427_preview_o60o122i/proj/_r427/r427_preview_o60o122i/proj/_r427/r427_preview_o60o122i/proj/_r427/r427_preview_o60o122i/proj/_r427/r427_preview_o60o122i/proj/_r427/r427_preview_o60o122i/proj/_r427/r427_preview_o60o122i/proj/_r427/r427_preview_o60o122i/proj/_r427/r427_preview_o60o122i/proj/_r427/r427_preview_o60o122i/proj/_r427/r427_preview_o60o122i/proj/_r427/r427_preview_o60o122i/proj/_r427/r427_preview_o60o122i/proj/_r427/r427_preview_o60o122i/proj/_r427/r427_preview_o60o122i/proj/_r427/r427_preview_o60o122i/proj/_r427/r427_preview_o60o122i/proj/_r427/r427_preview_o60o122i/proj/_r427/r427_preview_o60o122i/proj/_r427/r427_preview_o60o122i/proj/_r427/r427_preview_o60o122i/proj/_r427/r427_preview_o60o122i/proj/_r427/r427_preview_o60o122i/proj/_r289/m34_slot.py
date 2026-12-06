import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== A. TechnoClass vtable 0x7f4960 : slots 8..20 ===")
for i in range(8,22):
    print("   slot %2d @%08x -> %08x"%(i,0x7f4960+4*i,d32(0x7f4960+4*i) or 0))
print("=== B. what class owns setter 0x7018c0? enclosing fn head ===")
# find fn start: scan back from 0x7018c0 through padding
for a in (0x701740,0x7017a0,0x701800,0x701830,0x701860):
    print("   %08x %s"%(a," ".join("%02x"%b for b in rd(a,8))))
print("=== C. +0x41a byte: which vtable class is it? Use writers' functions ===")
for site in (0x6f2fb5,0x6f3f55,0x707a94,0x741862,0x701751):
    print("  --- writer %08x"%site)
    for a,sz,mn,op in dis(site-0x20,0x28):
        mark=" <<<" if a==site else ""
        print("     %08x %-22s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
print("=== D. vtable slot 9 of 0x7f4960 = 0x6f3f40 -> body ===")
for a,sz,mn,op in dis(0x6f3f40,0x60):
    print("   %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
