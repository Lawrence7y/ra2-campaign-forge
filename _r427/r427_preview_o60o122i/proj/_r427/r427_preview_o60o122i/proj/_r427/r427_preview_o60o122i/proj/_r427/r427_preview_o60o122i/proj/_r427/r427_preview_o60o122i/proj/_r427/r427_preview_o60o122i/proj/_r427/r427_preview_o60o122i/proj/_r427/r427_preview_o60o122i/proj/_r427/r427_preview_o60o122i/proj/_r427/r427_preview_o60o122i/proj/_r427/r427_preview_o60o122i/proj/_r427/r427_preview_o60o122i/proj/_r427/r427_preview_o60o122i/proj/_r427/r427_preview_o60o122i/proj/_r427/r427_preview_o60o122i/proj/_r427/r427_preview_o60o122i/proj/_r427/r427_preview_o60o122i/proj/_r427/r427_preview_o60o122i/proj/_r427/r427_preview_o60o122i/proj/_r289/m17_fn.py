import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
rows=[l.rstrip('\n').split('\t') for l in open('_r281_lead/insn.tsv')]
A={int(r[0],16):(r[2],r[3]) for r in rows}
addrs=sorted(A)
def prev(a): i=bisect.bisect_left(addrs,a); return addrs[i-1] if i>0 else None
def fstart(a):
    # walk back over padding (int3 0xcc / nop 0x90) then one more instruction
    cur=a
    for _ in range(400):
        p=prev(cur)
        if p is None: break
        mn,op=A[p]
        b=rd(p,len(bytes.fromhex(''))) # unused
        raw=rd(p,16)
        if raw[:1] in (b'\xcc',b'\x90') and len(raw)==1:
            cur=p; continue
        # check if p is a 1-byte nop/cc
        sz=None
        for d,ins in ((1,raw[:1]),(2,raw[:2]),(3,raw[:3])):
            pass
        cur=p
        # continue until we hit a ret or a known prologue push ebp after padding
        if mn=='ret':
            return cur
        if mn in ('push','sub') and op.startswith(('ebp','esp,')) and prev(cur) and rd(prev(cur),1) in (b'\xcc',b'\x90'):
            return cur
    return cur
def vptrs_in(f0,f1):
    out=[]
    for a in addrs:
        if a<f0 or a>=f1: continue
        mn,op=A[a]
        if mn!='mov' or ',' not in op: continue
        d,s=op.split(',',1)
        s=s.strip()
        if d.strip().startswith('dword ptr [') and s.startswith('0x'):
            try: v=int(s,16)
            except: continue
            if 0x7de000<=v<0x800000: out.append((a,v))
    return out
stores=[0x595aa5,0x665958,0x669a54,0x69712e,0x6f2d1b,0x6f4610,0x701735,0x7018c4,0x707a8e,0x75f1d3]
print("=== enclosing function + vtable writes per +0x21c store site ===")
for s in stores:
    f=fstart(s)
    # forward bound: next address with padding of >=2 cc/90 followed by prologue — approximate by first ret after s +1
    f1=None
    for a in addrs:
        if a>s and A[a][0]=='ret':
            f1=a+1; break
    vs=vptrs_in(f,f1)
    print("%08x store -> fn~%08x..%08x  vptr writes: %s"%(s,f,f1,[("%08x"%a,"%08x"%v) for a,v in vs[:6]]))
print()
print("=== deref-candidate readers: full context ===")
for a in (0x41d59f,0x4c9dd3,0x4c9e27,0x4823d6,0x4a7529,0x44527b):
    print("--- %08x"%a)
    st=fstart(a)
    print("   fn~%08x"%st)
    for x,sz,mn,op in dis(a-0x18,0x40):
        m=" <<<" if x==a else ""
        print("   %08x %-22s %s %s%s"%(x," ".join("%02x"%b for b in rd(x,sz)),mn,op,m))
