#!/usr/bin/env python3
# R282 main: full BCD dump for MouseClass / TabClass / ScrollClass, and test
# hypothesis: mdisp(INoticeSink)=0x5518 == base_subobject_mdisp + 8.
import sys, collections
sys.path.insert(0,'_r279')
from common import B, SECS, TIVFT, sec_of, dw, raw_span

def tdn(td):
    if td is None or dw(td)!=TIVFT: return None
    o=sec_of(td+8)[1]
    if o is None: return None
    r=B[o:o+96].split(b'\x00')[0]
    try: s=r.decode('ascii')
    except Exception: return None
    return s if '.?A' in s else None

def chd_bcd(chd):
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): return None
    out=[]
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: return None
        nm=tdn(dw(p))
        if nm is None: return None
        out.append((i,nm,dw(p+4),dw(p+8),p))
    return out

CH = {'.?AVMouseClass@@':None,'.?AVTabClass@@':None,'.?AVScrollClass@@':None}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-0x13,4):
        if dw(va)!=0: continue
        nm=tdn(dw(va+0xc))
        if nm in CH and dw(va+4)==0x5518:
            CH[nm]=(va,dw(va+0x10))
for nm,v in CH.items():
    print('=== %s COL=%s CHD=%s ==='%(nm, hex(v[0]), hex(v[1])))
    bcd=chd_bcd(v[1]) or []
    print('  entries=%d'%len(bcd))
    for i,n2,ncb,md,p in bcd:
        tag=''
        if n2 in ('.?AVINoticeSink@@','.?AVINoticeSource@@','.?AUIRTTITypeInfo@@'): tag='  <== interface'
        print('   [%2d] mdisp=%-6d (0x%-4x) ncb=%-2d %-44s%s'%(i,md,md,ncb,n2,tag))
    # hypothesis test
    base=[ (n2,md) for i,n2,ncb,md,p in bcd if md==0x5510 ]
    print('  entries with mdisp==0x5510:', base)
    print('  entries with mdisp==0x5518:', [(n2,md) for i,n2,ncb,md,p in bcd if md==0x5518])
