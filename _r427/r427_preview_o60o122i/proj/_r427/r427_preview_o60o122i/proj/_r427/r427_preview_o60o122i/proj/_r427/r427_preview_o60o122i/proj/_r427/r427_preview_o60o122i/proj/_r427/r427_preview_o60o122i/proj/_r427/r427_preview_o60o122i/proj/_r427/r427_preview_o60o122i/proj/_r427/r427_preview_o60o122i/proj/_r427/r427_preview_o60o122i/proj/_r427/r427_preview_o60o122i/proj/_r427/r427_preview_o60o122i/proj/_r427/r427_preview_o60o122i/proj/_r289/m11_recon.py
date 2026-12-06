import sys,struct
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of,show
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
ADDR=set(int(r[0],16) for r in rows)
def bnd(a):
    return "BOUNDARY-OK" if a in ADDR else "NOT-BOUNDARY"
tgt=[0x669a3f,0x6f2d0b,0x6f2d1b,0x6f2cd5,0x665908,0x7514d0,0x683633,0x6851fc,0x685659,0x4f56e5,0x665916,0x68ad0c,0x6f2cf3,0x6f2d2d,0x595aa5,0x665958,0x669a54,0x6f4610,0x701735,0x7018c4,0x707a8e,0x75f1d3,0x69712e]
print("=== 0 ADDR BOUNDARY CHECKS ===")
for a in tgt:
    print("%08x %s sec=%s bytes=%s"%(a,bnd(a),sec_of(a)," ".join("%02x"%b for b in rd(a,6))))
print("=== 1 0x7514d0 body (first 60) ===")
n=0
for a,sz,mn,op in dis(0x7514d0,0x300):
    print("%08x: %-24s %s %s"%("","","","") if False else "%08x %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
    n+=1
    if mn=='ret' or n>59: break
print("=== 2 0x6f2cd5 body (first 70) ===")
n=0
for a,sz,mn,op in dis(0x6f2cd5,0x300):
    print("%08x %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
    n+=1
    if mn=='ret' or n>69: break
print("=== 3 0x665908 body (first 50) ===")
n=0
for a,sz,mn,op in dis(0x665908,0x200):
    print("%08x %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
    n+=1
    if mn=='ret' or n>49: break
