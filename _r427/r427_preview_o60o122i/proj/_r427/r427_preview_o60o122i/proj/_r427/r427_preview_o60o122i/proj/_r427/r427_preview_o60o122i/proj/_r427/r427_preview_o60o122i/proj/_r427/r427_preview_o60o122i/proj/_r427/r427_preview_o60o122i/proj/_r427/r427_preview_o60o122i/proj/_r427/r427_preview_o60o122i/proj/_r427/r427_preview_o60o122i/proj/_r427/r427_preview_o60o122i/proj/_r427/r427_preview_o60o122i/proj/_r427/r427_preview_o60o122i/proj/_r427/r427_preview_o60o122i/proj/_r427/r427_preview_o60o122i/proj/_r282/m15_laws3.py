#!/usr/bin/env python3
# R282 main: three inheritance/array laws with controls.
#  L_p (prefix law): with N = number of BCD entries, entry i has numContainedBases == N-1-i.
#  L_b (slot1-is-base law): entry 1 is the direct base of entry 0  <=>  ncb[1] == ncb[0]-1 and
#       ncb[0] == N-2 (same statement, so check independence by name: slot1 name must equal the class
#       that entry 0's own BCD chain declares as its base -- approximated here by ncb relation only).
#  L_i (interface count): count entries whose TypeDescriptor name starts with .?AU (COM interface / struct).
import sys, struct, collections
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
print('CHD=%d'%len(parsed))
pref=0; pv=[]
slot1base=0; s1=[]
ifc=collections.Counter()
for chd,e in parsed.items():
    N=len(e)
    if all(ncb==N-1-i for i,(nm,ncb,md) in enumerate(e)): pref+=1
    else: pv.append((e[0][0],hex(chd),N,[ncb for _,ncb,_ in e]))
    if N>=2 and e[1][1]==e[0][1]-1: slot1base+=1
    else: s1.append((e[0][0],hex(chd),e[0][1],e[1][1] if N>=2 else None))
    ifc[sum(1 for nm,_,_ in e if nm.startswith('.?AU'))]+=1
print('L_p prefix law  %d/%d   violations %d'%(pref,len(parsed),len(pv)))
print('  violation sample:', pv[:4])
print('L_b slot1 ncb == slot0 ncb - 1 : %d/%d   violations %d'%(slot1base,len(parsed),len(s1)))
print('  violation sample:', s1[:4])
print('L_i interface(.?AU) count histogram:', sorted(ifc.items()))
print('CONTROLS')
print('  neg: ncb == N-1-i+1 (off by one up) -> %d'%sum(1 for e in parsed.values() if all(ncb==len(e)-i for i,(_,ncb,_) in enumerate(e))))
print('  neg: slot1 ncb == slot0 ncb     -> %d'%sum(1 for e in parsed.values() if len(e)>=2 and e[1][1]==e[0][1]))
# who are the 3 classes with a 21784 entry
print('=== entries with mdisp 0x5518 ===')
for chd,e in parsed.items():
    for i,(nm,ncb,md) in enumerate(e):
        if md==0x5518: print('   %s idx=%d ncb=%d N=%d'%(nm,i,ncb,len(e)))
print('=== entries with mdisp 0x6c0 (1728) ===')
for chd,e in parsed.items():
    for i,(nm,ncb,md) in enumerate(e):
        if md==1728: print('   %s idx=%d ncb=%d N=%d class=%s'%(nm,i,ncb,len(e),e[0][0]))
