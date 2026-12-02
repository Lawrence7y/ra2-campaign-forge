import sys, struct, bisect, re
sys.path.insert(0, '_r287b')
from lib import rd, dis, r2o, sec_of
INS={}; ks=[]
for line in open('_r281_lead/insn.tsv'):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3]); ks.append(a)
ks.sort()
def win(a,n):
    i=bisect.bisect_left(ks,a); return ks[i:i+n]
print("=== A. region 0x687f00..0x6881e0 ===")
for a,sz,mn,op in dis(0x687f00, 0x2e0):
    print("%08x %-24s %s %s" % (a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print()
print("=== B. writers/readers of [reg+0x1ec] ===")
for off in (0x1ec,0x1ed,0x1ee):
    print("--- offset", hex(off))
    hits=[a for a in ks if ('+ 0x%x]'%off) in INS[a][1] or ('+ 0x%x],'%off) in INS[a][1]]
    print("   count:", len(hits))
    for a in hits:
        print("   %08x %-26s %s %s" % (a, "", INS[a][0], INS[a][1]))
