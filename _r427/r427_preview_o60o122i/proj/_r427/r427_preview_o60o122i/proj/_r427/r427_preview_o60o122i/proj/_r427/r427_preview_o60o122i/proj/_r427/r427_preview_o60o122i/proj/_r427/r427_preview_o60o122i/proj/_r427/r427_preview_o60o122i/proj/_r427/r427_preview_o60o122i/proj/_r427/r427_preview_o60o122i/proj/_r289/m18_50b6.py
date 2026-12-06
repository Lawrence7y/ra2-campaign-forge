import sys,struct,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
A={int(r[0],16):(r[2],r[3]) for r in rows}
addrs=sorted(A)
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def typename(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,300)
    return s.split(b'\x00')[0].decode('latin1') if s else None
print("=== 1 vptr -> RTTI name ===")
for v in (0x7eaa08,0x7f0d3c,0x7eb6d4,0x7e4e78,0x7e4dd8,0x7e4db8,0x7f11f4,0x7f11d4,0x7f11b4,0x7e5bc4,0x7ed1dc,0x7f4960,0x7f4944,0x7f493c,0x7f4934,0x7e920c,0x7e17ac,0x7e4f64):
    print("%08x -> %s"%(v,typename(v)))
print("=== 2 call sites of 0x50b6f0 with ecx provenance ===")
cs=[a for a,(mn,op) in A.items() if mn=='call' and op.strip()=='0x50b6f0']
print("n=",len(cs))
def pre(a,k=6):
    out=[];cur=a
    while len(out)<k:
        cur=bisect.bisect_left(addrs,cur)-1
        if cur<0: break
        p=addrs[cur]; out.append((p,A[p])); cur=p
    return list(reversed(out))
from collections import Counter
prov=Counter(); rowsout=[]
for a in sorted(cs):
    w=pre(a,6)
    e=None
    for p,(mn,op) in reversed(w):
        if mn in ('mov','lea','pop','xor','and','or') and op.startswith('ecx,') or op=='ecx, ecx':
            e=(p,mn,op); break
        if mn=='call' or mn=='ret': break
    key=e[2] if e else 'NONE'
    prov[key]+=1
    rowsout.append((a,e))
print("ecx provenance histogram (top 15):",prov.most_common(15))
print("--- first 25 sites ---")
for a,e in rowsout[:25]: print("%08x  ecx<-%s"%(a,("%08x %s %s"%(e[0],e[1],e[2])) if e else "NONE"))
print("=== 3 for each store-site enclosing fn: does it also touch +0x1ec / +0x1ed ? ===")
stores=[0x595aa5,0x665958,0x669a54,0x69712e,0x6f2d1b,0x6f4610,0x701735,0x7018c4,0x707a8e,0x75f1d3]
def fstart(a):
    cur=a
    for _ in range(2000):
        i=bisect.bisect_left(addrs,cur)-1
        if i<0: break
        p=addrs[i]
        mn,op=A[p]
        if mn=='ret': return p+1 if False else p
        cur=p
    return cur
for s in stores:
    st=fstart(s)
    touching=[(a,mn,op) for a,(mn,op) in A.items() if st<=a<s and ('+0x1ec' in op or '+0x1ed' in op or '+0x214' in op or '+0x218' in op)]
    print("%08x prev-ret=%08x  sibling fields in [ret..store): %s"%(s,st,[("%08x"%a,op) for a,mn,op in touching][:6]))
