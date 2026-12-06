# -*- coding: utf-8 -*-
"""R278 m07: image-wide RTTI atlas (TD/CHD/COL/vtable) -- pure dword reads, no disasm.
Classes: TD magic 0x7f9594 ; CHD +8=n(1..60) +0xc=BCA ; COL +0xc=pTD +0x10=pCHD ; vtable T iff u32(T-4)=COL."""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,SECS
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
MAGIC=0x7f9594
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def align(va): return va%4==0
def cstr(va,n=140):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def tdname(td):
    if td is None or not align(td): return None
    if u32(td)!=MAGIC: return None
    s=cstr(td+8,140)
    if not s or not (s.startswith('.?A') or s.startswith('.?U')): return None
    return s
def chd_ok(p):
    if p is None or not align(p): return False
    n=u32(p+8); pb=u32(p+0xc)
    if n is None or pb is None or not (1<=n<=80) or not align(pb): return False
    b0=u32(pb)
    return tdname(u32(b0)) is not None if b0 is not None else False
def col_ok(c):
    if c is None or not align(c): return False
    return tdname(u32(c+0xc)) is not None and chd_ok(u32(c+0x10))
# 1 TDs
TDS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0+(0 if va0%4==0 else (4-va0%4)), va0+vs-8, 4):
        if u32(va)==MAGIC:
            s=cstr(va+8,140)
            if s and (s.startswith('.?A') or s.startswith('.?U')): TDS[va]=s
P('=== 1 TypeDescriptors:',len(TDS))
# 2 CHDs (candidates: dword at +0 == 0 or 1, search by structure)
CHDS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0+(0 if va0%4==0 else (4-va0%4)), va0+vs-0x10, 4):
        if u32(va) in (0,1) and chd_ok(va):
            n=u32(va+8)
            # require at least 2 distinct valid bcd TDs OR n==1 for sanity
            CHDS[va]=n
P('=== 2 CHD candidates:',len(CHDS))
# 3 COLs
COLS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0+(0 if va0%4==0 else (4-va0%4)), va0+vs-0x14, 4):
        if col_ok(va): COLS[va]=(tdname(u32(va+0xc)),u32(va+4),u32(va+0x10))
P('=== 3 COLs:',len(COLS))
# sanity: known five
for c,exp in ((0x7fb210,('AbstractTypeClass@@',0)),(0x7fb1a8,('AbstractTypeClass@@',4)),
              (0x7fb190,('AbstractTypeClass@@',8)),(0x7fb178,('AbstractTypeClass@@',12)),
              (0x7fc8b0,('CampaignClass@@',4)),(0x7fc898,('CampaignClass@@',8)),(0x7fc880,('CampaignClass@@',12))):
    v=COLS.get(c)
    P('  sanity COL %s -> %s expect %s'%(hex(c),v,exp))
# also COL immediately before each view-0 table
for T in (0x7e2000,0x7e4a28,0x7e1f50,0x7e1f34):
    c=u32(T-4)
    P('  [T-4] for T=%s = %s -> COL? %s'%(hex(T),hex(c) if c is not None else None, COLS.get(c)))
# 4 vtables
VT=[]
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0+(0 if va0%4==0 else (4-va0%4)), va0+vs-4, 4):
        v=u32(va)
        if v in COLS:
            T=va+4
            n=0
            while n<500 and intext(u32(T+4*n)): n+=1
            term=u32(T+4*n)
            VT.append((T,v,COLS[v][0],COLS[v][1],n,term))
P('=== 4 vtable candidates:',len(VT))
from collections import defaultdict
bycls=defaultdict(list)
for T,c,cls,off,n,term in VT: bycls[cls].append((off,T,n,term))
P('=== 5 per-class view sets (offset, T, slots, terminator) ===')
for cls in sorted(bycls, key=lambda k:(k or '')):
    lst=sorted(bycls[cls])
    P('  %-58s views=%d  %s'%(cls,len(lst),' '.join('{off%d:T%x/n%d/term%x}'%(o,T,n,t if t is not None else 0) for o,T,n,t in lst)))
# 6 the abstract family pattern check
P('=== 6 pattern check: any class whose view0 n>=1 ===')
pat=defaultdict(list)
for cls,lst in bycls.items():
    pat[tuple(sorted((o,n) for o,T,n,t in lst))].append(cls)
for k in sorted(pat,key=lambda x:-len(pat[x])):
    P('  pattern %s : %d classes : %s'%(k,len(pat[k]),pat[k][:6]))
open('/home/t628/projects/ra2-campaign-forge/_r278/m07_atlas.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
