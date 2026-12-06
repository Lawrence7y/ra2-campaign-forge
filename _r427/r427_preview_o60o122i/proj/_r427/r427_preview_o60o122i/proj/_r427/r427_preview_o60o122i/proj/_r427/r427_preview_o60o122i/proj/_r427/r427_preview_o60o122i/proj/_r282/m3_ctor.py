#!/usr/bin/env python3
# R282 main: (1) rel32 call/jmp scan to find real callers of ctor 0x4105a0 and of stubs;
# (2) vtable extent = [COL_k+4, COL_{k+1}) for the 4 AbstractClass sub-vtables;
# (3) assert BCD slot1 == base of slot0 over ALL CHDs (n=954 style) -- independent check of R281 tie-break.
import sys, struct, collections
sys.path.insert(0,'_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

tb=sec_of(0x401000)[1]; TSZ=0x3df38d; text=B[tb:tb+TSZ]
md=Cs(CS_ARCH_X86,CS_MODE_32)

def rel32_scan(targets):
    """stream disasm_lite in 64KB chunks, collect direct call/jmp to any target."""
    hits=collections.defaultdict(list)
    tset=set(targets); pos=0; ins=0
    while pos<TSZ:
        chunk=text[pos:pos+0x8000]
        for a,sz,mn,op in md.disasm_lite(chunk,0x401000+pos):
            ins+=1
            if mn in ('call','jmp') and op.startswith('0x'):
                try: t=int(op,16)
                except ValueError: continue
                if t in tset: hits[t].append(a)
        pos+=0x8000
        del chunk
    return hits, ins

TGT=[0x4105a0,0x410580,0x410590,0x4105e0,0x4105f0,0x410600,0x410210,0x410220,0x410230]
hits,ins=rel32_scan(TGT)
print('STREAM_INSNS %d'%ins)
for t in TGT:
    print('  rel32 -> 0x%x : %d callers %s'%(t,len(hits[t]),' '.join('0x%x'%x for x in hits[t][:12])))

print('=== vtable extents for AbstractClass sub-views ===')
for col,vt in ((0x7fafd8,0x7e1f24),(0x7faff0,0x7e1f2c),(0x7fb008,0x7e1f34),(0x7fb118,0x7e1f50)):
    nxt={0x7fafd8:0x7faff0,0x7faff0:0x7fb008,0x7fb008:0x7fb118}.get(col)
    end=nxt+4 if nxt else vt+4*8
    slots=[dw(a) for a in range(vt,end,4)]
    print('  vt=0x%x mdisp=%d slots=%d %s'%(vt,dw(col+4),len(slots),' '.join('0x%x'%s for s in slots)))

print('=== BCD slot1 == base-of-slot0 across all CHDs (independent check) ===')
def cols_all():
    r=[]
    for sec in ('.rdata','.data'):
        b,sp=raw_span(sec)
        for va in range(b,b+sp-0x13,4):
            if dw(va)!=0: continue
            nm=tdn(dw(va+0xc))
            if nm: r.append((va,dw(va+4),nm,dw(va+0x10)))
    return r
def chd_bcd(chd):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): return None
    r=[]
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: return None
        nm=tdn(dw(p))
        if nm is None: return None
        r.append((nm,dw(p+4),dw(p+8)))
    return r
cs=cols_all(); chds=sorted({c[3] for c in cs})
print('CHDS %d'%len(chds))
ok=eq=0; tot=0; samples=[]
for chd in chds:
    b=chd_bcd(chd)
    if not b: continue
    tot+=1
    # slot0 = main (mdisp 0), slot1
    s0,s1=b[0],b[1]
    tot_ = tot
    if s0[0]==s1[0]: eq+=1
    else: samples.append((hex(chd),s0[0],s1[0]))
print('CHD_PARSED %d  slot0_name==slot1_name: %d'%(tot,eq))
print('MISMATCH_SAMPLES %d %s'%(len(samples),samples[:6]))
