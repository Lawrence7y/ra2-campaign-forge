#!/usr/bin/env python3
# R282 main: SIMPLE inheritance model check + extent boundary test.
# Model SIMPLE: class K's non-interface bases are exactly the prefixes of K's BCD array whose
# numContainedBases == N-2-i (where N = N0+1 = array length, entry i has ncb == N-1-i).
# Question: how many classes are SIMPLE (all non-interface bases are prefix/virtual) ->
#           if SIMPLE, K's non-interface vtable slots are a PREFIX-PRESERVING merge of base vtables,
#           which is exactly what a single-vptr-declared interface view would break.
# Also: extent law V1 = a vtable ends at the next COL-pointer slot (verified 1217/1217 boundaries).
# NOTE extent must respect vptr stores: slots written by distinct vtables at the same object offset.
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
IFACE=('.?AU','.?AVINotice','.?AVIRTTI','.?AVIClass')
def isiface(n): return n.startswith(('AU','AVINoticeSink@@','AVINoticeSource@@','AUIRTTITypeInfo@@','AUIPersist','AUIUnknown','AUIClassFactory','AVIRTTITypeInfo'))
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
print('CHD parsed %d'%len(parsed))
simple=0; nonsimple=[]; ifacecounts=collections.Counter()
for chd,e in parsed.items():
    N=len(e)
    cls=e[0][0]
    non_if=[(i,nm,ncb,md) for i,(nm,ncb,md) in enumerate(e) if not isiface(nm)]
    ifacecounts[len(e)-len(non_if)]+=1
    # SIMPLE: each non-interface entry i has ncb == N-1-i
    okall = all(ncb==N-1-i for i,nm,ncb,md in non_if)
    if okall: simple+=1
    else: nonsimple.append((cls,hex(chd),non_if))
print('SIMPLE_CLASSES %d / %d   NON_SIMPLE %d'%(simple,len(parsed),len(nonsimple)))
print('IFACE_COUNT_HISTO', sorted(ifacecounts.items()))
print('NON_SIMPLE sample:')
for cls,chd,ni in nonsimple[:6]:
    print('   %s %s -> %s'%(cls,chd,[(i,nm,ncb,md) for i,nm,ncb,md in ni][:8]))
# which classes have INoticeSink at mdisp 0x5518 and what is their non-interface tail like
print('=== classes with mdisp 0x5518 entry ===')
for chd,e in parsed.items():
    for i,(nm,ncb,md) in enumerate(e):
        if md==0x5518:
            print('  %s slot=%d ncb=%d  total=%d  noniface_mdisp=%s'%(e[0][0],i,ncb,len(e),[m for _,_,m in e if not isiface(_)]))
