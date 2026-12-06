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
print("=== 1 allocation sizes ===")
print("  HouseClass: 0x687f9b push 0x160b8 before 0x687fa8 call 0x7c8e17:", rd(0x687f9b,5).hex()=='6818b60100')
print("=== 2 max offsets written by each ctor ===")
def maxoff(start,limit=0x200000,reg='esi'):
    mx=0; n=0; end=None
    for a,sz,mn,op in dis(start,0x4000):
        n+=1
        m=re.search(r'\[(esi|ebp|edi) \+ (0x[0-9a-f]+)\]',op)
        if m:
            v=int(m.group(2),16)
            if v<0x200000: mx=max(mx,v)
        if mn=='ret' and n>50: end=a; break
    return mx,end,n
mx,en,n=maxoff(0x4f54a0)
print("  HouseClass ctor 0x4f54a0: insns=%d first-ret-after-50=%s max field offset=0x%x"%(n,hex(en) if en else None,mx))
mx2,en2,n2=maxoff(0x6f4500)
print("  TechnoClass ctor 0x6f4500: insns=%d first-ret-after-50=%s max field offset=0x%x"%(n2,hex(en2) if en2 else None,mx2))
print("=== 3 TechnoClass allocation size ===")
import bisect
TSV='_r281_lead/insn.tsv'
rows=[l.rstrip('\n').split('\t') for l in open(TSV)]
A={int(r[0],16):(r[2],r[3]) for r in rows}
addrs=sorted(A)
cs=[a for a,(mn,op) in A.items() if mn=='call' and op.strip()=='0x6f4500']
print("  direct ctor call sites:",["%08x"%c for c in cs][:10],"n=",len(cs))
for c in cs[:4]:
    i=bisect.bisect_left(addrs,c)-1
    seq=[]
    while len(seq)<4 and i>=0:
        seq.append((addrs[i],A[addrs[i]])); i-=1
    print("   %08x prev: %s"%(c,[("%08x"%p,mn,op) for p,(mn,op) in seq]))
print("=== 4 does HouseClass ctor write +0x1ec/+0x1ed/+0x5778/+0x5779/+0x56f8 ===")
w={}
for a,sz,mn,op in dis(0x4f54a0,0x1200):
    m=re.search(r'\[ebp \+ (0x[0-9a-f]+)\]',op)
    if m and mn=='mov': w.setdefault(int(m.group(1),16),[]).append(a)
    if mn=='ret' and a>0x4f5a00: break
for off in (0x1ec,0x1ed,0x5778,0x5779,0x56f8,0x1fc,0x30,0x34):
    print("   +0x%-5x -> %s"%(off,["%08x"%x for x in w.get(off,[])][:3] or "ABSENT in scanned window"))
print("=== 5 pointee field 0x5778 also read by whom ===")
print("  demo: 0x44004f reads [esi+0x21c] then writes [eax+0x5778] (byte 1)")
