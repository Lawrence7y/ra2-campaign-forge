#!/usr/bin/env python3
# R282 main: cross-tab of three array-shape laws, exact counts, with controls.
#   L_prefix : ncb[i] == N-1-i for all i  (linear single-chain listing)
#   L_slot1  : ncb[1] == ncb[0]-1        (only defined when N>=2)
#   has_ifc  : any entry whose demangled name starts with .?AU (COM interface / struct typedef)
import sys, collections
sys.path.insert(0,'_r279')
from common import B, TIVFT, sec_of, dw, raw_span
def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None
COLS=[]
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x14+1,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm: COLS.append((va,dw(va+4),nm,dw(va+0x10)))
parsed={}
for chd in sorted({c[3] for c in COLS}):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): continue
    e=[];ok=True
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: ok=False;break
        nm=tdn(dw(p))
        if nm is None: ok=False;break
        e.append((nm,dw(p+4),dw(p+8)))
    if ok: parsed[chd]=e
print('CHD=%d  with N==1: %d  with N>=2: %d'%(len(parsed),
      sum(1 for e in parsed.values() if len(e)==1),
      sum(1 for e in parsed.values() if len(e)>=2)))
xt=collections.Counter(); xt2=collections.Counter()
for chd,e in parsed.items():
    N=len(e)
    pref=all(ncb==N-1-i for i,(nm,ncb,md) in enumerate(e))
    ifc=any(nm.startswith('.?AU') for nm,ncb,md in e)
    xt[(pref,ifc)]+=1
    if N>=2:
        xt2[(e[1][1]==e[0][1]-1, ifc)]+=1
print('XTab (prefix_law, has_interface):')
for k in sorted(xt): print('   %s -> %d'%(k,xt[k]))
print('XTab (slot1_ncb==slot0_ncb-1, has_interface) over N>=2:')
for k in sorted(xt2): print('   %s -> %d'%(k,xt2[k]))
print('--- controls ---')
print(' neg prefix off-by-one: %d'%sum(1 for e in parsed.values() if all(ncb==len(e)-i for i,(_,ncb,_) in enumerate(e))))
print(' prefix law on N==1 subset (vacuous): %d/%d'%(sum(1 for e in parsed.values() if len(e)==1 and e[0][1]==0),sum(1 for e in parsed.values() if len(e)==1)))
print('--- the 99 prefix violations: names ---')
bad=[(e[0][0],hex(c),len(e)) for c,e in parsed.items() if not all(ncb==len(e)-1-i for i,(nm,ncb,md) in enumerate(e))]
print(' count %d'%len(bad))
for x in sorted(bad)[:20]: print('   ',x)
