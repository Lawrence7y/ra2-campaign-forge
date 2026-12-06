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
TSV='_r281_lead/insn.tsv'
INS={};RET=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3])
    if f[2]=='ret': RET.append(a)
addrs=sorted(INS)
print("=== 1 writers of byte +0x41a ===")
w=[]
for a,(mn,op) in sorted(INS.items()):
    if mn in ('mov','or','and') and ', ' in op:
        d,s=op.split(', ',1)
        if d.startswith('byte ptr') and '+ 0x41a]' in d: w.append((a,mn,op))
print("  n=%d"%len(w))
for a,mn,op in w: print("   %08x %-6s %-40s %s"%(a,mn,op," ".join("%02x"%b for b in rd(a,8))))
def fnb(a):
    i=bisect.bisect_left(RET,a); return (RET[i-1]+1) if i>0 else 0x401000
print("=== 2 TechnoClass vtable 0x7f4960 slot scan: which slots point at 0x7018c0 / 0x701735 ? ===")
for i in range(0,0x400,4):
    v=d32(0x7f4960+i)
    if v in (0x7018c0,0x7018b0,0x701890,0x7018e6,0x701735,0x701440):
        print("   slot %d @%08x -> %08x"%(i//4,0x7f4960+i,v))
print("  (list of first 12 slots)", ["%08x"%(d32(0x7f4960+4*i) or 0) for i in range(12)])
print("=== 3 near 0x7018c0: find enclosing fn start by padding scan ===")
for a in range(0x701840,0x7018c0):
    print("   %08x %s"%(a,rd(a,4).hex()))
print("=== 4 sample of +0x21c-reader sites: nearby Techno-family offsets ===")
samples=[0x417d10,0x41631f,0x414573,0x469261,0x41d59f,0x4823d6]
for s in samples:
    print("  --- %08x (fn %08x)"%(s,fnb(s)))
    lo=s-0x40
    cnt=0
    for x in range(lo,s+0x20):
        if x in INS:
            mn,op=INS[x]
            mark=" <<<" if x==s else ""
            if '+ 0x21c]' in op or '+ 0x83]' in op or '+ 0x214]' in op or '+ 0x1ed]' in op or '+ 0x41a]' in op or mn=='call':
                print("     %08x %-8s %s%s"%(x,mn,op,mark))
                cnt+=1
    if cnt==0: print("     (no anchor hits)")
print("=== 5 who calls setter 0x7018c0: search call targets & vtable slots mentioning it ===")
hits=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    if f[2] in ('call','jmp') and f[3].strip()=='0x7018c0': hits.append(int(f[0],16))
print("  direct:",["%08x"%h for h in hits])
# vtable slots anywhere in .rdata/.data pointing to 0x7018c0
cnt=0
for va in range(0x7e1000,0x87e000,4):
    if d32(va)==0x7018c0:
        print("  vtable slot %08x (slot owner vt=%08x)"%(va,va)); cnt+=1
        if cnt>8: break
if cnt==0: print("  no vtable slot references 0x7018c0 (=> not virtual / or thunked)")
