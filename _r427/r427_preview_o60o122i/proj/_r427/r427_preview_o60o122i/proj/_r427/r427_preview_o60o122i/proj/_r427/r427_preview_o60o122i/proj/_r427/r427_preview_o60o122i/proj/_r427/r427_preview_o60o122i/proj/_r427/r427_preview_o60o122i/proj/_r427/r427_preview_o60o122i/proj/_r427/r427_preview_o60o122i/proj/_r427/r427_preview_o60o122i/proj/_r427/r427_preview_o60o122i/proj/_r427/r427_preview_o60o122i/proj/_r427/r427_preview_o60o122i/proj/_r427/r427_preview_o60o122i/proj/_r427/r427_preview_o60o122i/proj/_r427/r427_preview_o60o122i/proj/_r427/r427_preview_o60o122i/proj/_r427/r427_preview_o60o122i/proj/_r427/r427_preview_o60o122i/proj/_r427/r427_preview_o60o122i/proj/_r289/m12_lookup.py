import sys,struct
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
print("=== 1 callers of 0x7514d0 (E8 rel32 scan on full corpus) ===")
cs=[]
for r in rows:
    a=int(r[0],16)
    if r[2]=='call' and r[3].startswith('0x7514d0'):
        cs.append(a)
print("direct call sites:", [("%08x"%a) for a in cs], "n=",len(cs))
print("=== 2 globals used by 0x7514d0 ===")
for g in (0xb1d37c,0xb1d388,0xb1d384,0x846574):
    b=rd(g,4); print("%08x sec=%s raw=%s d32=%s"%(g,sec_of(g),b.hex(),d32(g)))
print("=== 3 who writes 0xb1d37c / 0xb1d388 ===")
for g in (0xb1d37c,0xb1d388):
    hits=[(r[0],r[2],r[3]) for r in rows if ('0x%08x'%g) in r[3]]
    print("global %08x refs=%d"%(g,len(hits)))
    for h in hits[:40]: print("   ",h)
print("=== 4 body 0x405170 (first 40) ===")
n=0
for a,sz,mn,op in dis(0x405170,0x200):
    print("%08x %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if mn=='ret' or n>39: break
print("=== 5 context 0x6699e0..0x669a70 ===")
for a,sz,mn,op in dis(0x6699c0,0xc0):
    mark=" <<<" if a in (0x669a3f,0x669a54) else ""
    print("%08x %-20s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
