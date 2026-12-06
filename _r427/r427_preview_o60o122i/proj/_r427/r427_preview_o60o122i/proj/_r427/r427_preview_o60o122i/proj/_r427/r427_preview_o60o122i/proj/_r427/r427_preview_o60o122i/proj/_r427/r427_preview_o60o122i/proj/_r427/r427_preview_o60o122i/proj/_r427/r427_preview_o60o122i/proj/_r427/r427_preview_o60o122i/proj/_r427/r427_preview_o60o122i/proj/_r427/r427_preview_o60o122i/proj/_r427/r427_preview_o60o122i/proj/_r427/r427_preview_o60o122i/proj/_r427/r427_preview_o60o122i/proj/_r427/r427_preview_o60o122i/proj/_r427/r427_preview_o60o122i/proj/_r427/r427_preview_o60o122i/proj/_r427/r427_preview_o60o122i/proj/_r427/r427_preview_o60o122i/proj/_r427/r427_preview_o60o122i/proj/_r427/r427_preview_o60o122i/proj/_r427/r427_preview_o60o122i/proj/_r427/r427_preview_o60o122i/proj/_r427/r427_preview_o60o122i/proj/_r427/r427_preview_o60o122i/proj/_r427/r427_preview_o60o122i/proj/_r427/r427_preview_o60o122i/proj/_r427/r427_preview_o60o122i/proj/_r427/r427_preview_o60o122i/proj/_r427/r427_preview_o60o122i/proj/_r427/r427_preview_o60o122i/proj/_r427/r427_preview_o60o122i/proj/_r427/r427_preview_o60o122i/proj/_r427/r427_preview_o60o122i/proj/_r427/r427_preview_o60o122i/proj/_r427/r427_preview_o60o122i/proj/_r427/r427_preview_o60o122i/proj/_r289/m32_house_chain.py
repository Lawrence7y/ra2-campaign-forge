import sys,struct,re,bisect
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
print("=== 1 0x687fa8..0x687fd0 : new HouseClass -> ebp ===")
for a,sz,mn,op in dis(0x687fa8,0x30):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("=== 2 HouseClass ctor 0x4f54a0 writes [ebp],0x7ea8a0 ? ===")
print("  0x4f5dcc bytes=%s -> %s"%(" ".join("%02x"%b for b in rd(0x4f5dcc,10)),rd(0x4f5dcc,10).hex()))
print("  tn(0x7ea8a0)=%s"%tn(0x7ea8a0))
print("=== 3 +0x41a readers/writers ===")
TSV='_r281_lead/insn.tsv'
h=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    if '+ 0x41a]' in f[3] or '+ 0x41a],' in f[3]: h.append((int(f[0],16),f[2],f[3]))
print("  n=%d"%len(h))
for a,mn,op in h[:16]: print("   %08x %-6s %s"%(a,mn,op))
print("=== 4 setter 0x7018c0 full bytes ===")
for a,sz,mn,op in dis(0x7018c0,0x30):
    print("  %08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("=== 5 0xa83d4c other writers' provenance ===")
for a,sz,mn,op in dis(0x52d9c9,0x20):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("  ---")
for a,sz,mn,op in dis(0x68ace0,0x18):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("=== 6 TechnoClass ctor 0x6f4500 head: vptr 0x7f4960 at [esi] then +0x21c/+0x41a zero then list insert ===")
for a,sz,mn,op in dis(0x6f4610,0x30):
    print("  %08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
print("=== 7 HouseClass +0x1ec/+0x1ed writers inside 0x6880xx (fn start?) ===")
for a,sz,mn,op in dis(0x6880a0,0x30):
    mark=" <<<" if a in (0x6880ad,) else ""
    print("  %08x %-24s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
print("=== 8 count readers of HouseClass+0x21c semantics: sites where [X+0x21c] result is compared to [0xa83d4c] ===")
n=0
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); op=f[3]
    if '0xa83d4c' in op and f[2]=='cmp': n+=1
print("  cmp against 0xa83d4c: %d"%n)
