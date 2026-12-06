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
    s=rd(td+8,300); return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== 1 0x4f54a0 (ctor of object stored in 0xa83d4c) first 40 ===")
n=0
for a,sz,mn,op in dis(0x4f54a0,0x200):
    print("%08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if mn=='ret' or n>39: break
print("=== 2 vtable constants appearing in 0x4f54a0 body -> RTTI ===")
for a,sz,mn,op in dis(0x4f54a0,0x200):
    m=re.search(r', (0x7[0-9a-f]{5})$',op)
    if m and mn=='mov':
        v=int(m.group(1),16); print("   %08x %s -> %s"%(a,op,tn(v)))
print("=== 3 all sites writing [0xa83d4c] context 0x6880f0..0x688130 ===")
for a,sz,mn,op in dis(0x6880f0,0x50):
    mark=" <<<" if a in (0x688109,0x68810f) else ""
    print("%08x %-24s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
print("=== 4 who reads 0xa83d4c: first 12 with next insn ===")
TSV='_r281_lead/insn.tsv'
rows=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    if '0xa83d4c' in f[3]: rows.append((int(f[0],16),f[2],f[3]))
print("total",len(rows))
for a,mn,op in rows[:14]:
    print("   %08x %-6s %s"%(a,mn,op))
