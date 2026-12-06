import sys,struct,bisect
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
print("=== 1 0x50b6f0 full body (to first ret) ===")
n=0
for a,sz,mn,op in dis(0x50b6f0,0x80):
    print("%08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op)); n+=1
    if mn=='ret': break
print("=== 2 HouseClass vtable 0x7ea944 RTTI + neighbours ===")
for v in (0x7ea944,0x7e4df8,0x7e4e78,0x7e4dd8,0x7e4db8):
    print("%08x -> %s"%(v,tn(v)))
print("=== 3 field +0x1ec/+0x1ed write sites and their enclosing fn vptr ===")
TSV='_r281_lead/insn.tsv'
hits=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16)
    if not (f[2] in ('mov','or','and','xor')): continue
    op=f[3]
    if ', ' not in op: continue
    d,s=op.split(',',1)
    if not d.strip().startswith(('byte','dword')): continue
    if '+ 0x1ec]' in s or '+ 0x1ed]' in s: hits.append((a,f[2],op))
print("writes to +0x1ec/+0x1ed: %d"%len(hits))
for a,mn,op in hits[:20]: print("  %08x %-6s %-40s %s"%(a,mn,op," ".join("%02x"%b for b in rd(a,8))))
print("=== 4 does 0x66931d function reference 0xa8ec7c or TechnoClass vtables? (byte scan of its body) ===")
# find function extent: from 0x66931d forward to a ret followed by >=2 cc/90 padding then prologue
body=rd(0x66931d,0x2600)
import re
for pat,name in ((b'\x7c\xec\xa8\x00','0xa8ec7c'),(b'\x60\x49\x7f\x00','0x7f4960 TechnoClass vt'),(b'\x44\x49\x7f\x00','0x7f4944'),(b'\xa4\xa9\x83\x00','0x83a9a4 ChronoInSound'),(b'\x94\xa9\x83\x00','0x83a994 ChronoOutSound')):
    idx=[m.start()+0x66931d for m in re.finditer(re.escape(pat),body)]
    print("  %-24s hits=%d %s"%(name,len(idx),["%08x"%i for i in idx[:6]]))
