import sys, struct, bisect, re
sys.path.insert(0, '_r287b')
from lib import rd, dis
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
print("=== 0x6881d0..0x6882f0 ===")
for a,sz,mn,op in dis(0x6881d0, 0x120):
    print("%08x %-26s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
print("=== globals initial values in file image ===")
for g in (0xa8da78,0xa8da84,0xa8b274,0xa8b29c,0xa8b25c,0xa83c9c,0xa8b238,0xac1198,0xa8da80,0xa8b270,0xa8b278):
    print("  %08x = %08x" % (g, d32(g) if d32(g) is not None else -1))
print()
print("=== xref counts (any operand mention) ===")
for g in ("0xa8da78","0xa8da84","0xa8b274","0xa8b29c","0xa8b25c","0xa83c9c"):
    hits=[a for a in ks if g in INS[a][1]]
    print("  %s : %d  sites %s" % (g, len(hits), ' '.join('%x'%a for a in hits[:40])))
