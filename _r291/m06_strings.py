import sys, struct
sys.path.insert(0,'_r287b')
from lib import rd, dis, sec_of
def cs(va,n=80):
    b=rd(va,n); return b.split(b'\x00')[0]
print("=== strings ===")
for va in (0x83dc8c,0x824fd8,0x824fc8,0x83d838,0x82bf9c,0x82bfa4,0x889f64,0x824f80,0x824fa0):
    print("  %08x sec=%s : %r" % (va, sec_of(va), cs(va)))
print()
print("=== 0x7b66d0 body (mode4 name source) first 0x50 ===")
for a,sz,mn,op in dis(0x7b66d0,0x50):
    print("%08x %-24s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x7b7f90 / 0x7b6760 / 0x7b5400 first 0x30 each ===")
for f in (0x7b7f90,0x7b6760,0x7b5400):
    print(" -- %08x"%f)
    for a,sz,mn,op in dis(f,0x30):
        print("  %08x %-24s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== 0x50a5c0 and 0x500b40 first 0x40 each ===")
for f in (0x50a5c0,0x500b40):
    print(" -- %08x"%f)
    for a,sz,mn,op in dis(f,0x40):
        print("  %08x %-24s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
