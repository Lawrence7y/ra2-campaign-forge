#!/usr/bin/env python3
# R282 main self-test: A1 (COL/vtable/CHD counts) and A2 (array-length law) recomputed with
# an INDEPENDENT enumeration (no reuse of m8/m9 state), plus positive/negative controls.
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
        m=dw(va+4); td=dw(va+0xc); chd=dw(va+0x10)
        if None in (m,td,chd): continue
        nm=tdn(td)
        if not nm: continue
        COLS.append((va,m,nm,chd))
print('A1a COL_count = %d'%len(COLS))
CS={c[0] for c in COLS}
VTS={}
for sec in ('.rdata','.data'):
    b,sp=raw_span(sec)
    for va in range(b,b+sp-4,4):
        v=dw(va)
        if v in CS:
            nv=dw(va+4)
            if nv is not None and 0x401000<=nv<0x401000+0x3df38d:
                VTS[va+4]=v
print('A1b vtable_count = %d'%len(VTS))
print('A1c COL_without_vtable = %d'%len(CS-set(VTS.values())))
CHDS=sorted({c[3] for c in COLS})
print('A1d distinct_CHD = %d'%len(CHDS))
parsed=[]
for chd in CHDS:
    n=dw(chd+8); arr=dw(chd+0xc)
    if n is None or arr is None or not (1<=n<=4096): continue
    ents=[]
    ok=True
    for i in range(n):
        p=dw(arr+4*i)
        if p is None: ok=False; break
        nm=tdn(dw(p))
        if nm is None: ok=False; break
        ents.append((nm,dw(p+4),dw(p+8)))
    if ok: parsed.append((chd,ents))
print('A1e CHD_nonempty_parsed = %d'%len(parsed))
print('A1f CHD_with_slot1 = %d'%sum(1 for c,e in parsed if len(e)>=2))
print('=== A2 array-length law ===')
good=0; bad=[]
for chd,e in parsed:
    n=len(e); ncb=e[0][1]
    if n==ncb+1: good+=1
    else: bad.append((hex(chd),e[0][0],n,ncb))
print('A2 law len==ncb(slot0)+1 : %d/%d  violations %d'%(good,len(parsed),len(bad)))
print('   violations sample:', bad[:6])
print('A2 NEG len==ncb : %d'%sum(1 for chd,e in parsed if len(e)==e[0][1]))
print('A2 NEG len==ncb+2 : %d'%sum(1 for chd,e in parsed if len(e)==e[0][1]+2))
print('=== A7 slot1 TD diversity ===')
td1=collections.Counter()
for chd,e in parsed:
    if len(e)>=2: td1[e[1][0]]+=1
print('   distinct slot1 names %d, top %s (total %d)'%(len(td1), td1.most_common(3), sum(td1.values())))
print('=== A6 stub dword occurrences ===')
def occ(t):
    pat=struct.pack('<I',t); c=collections.Counter(); addrs=[]
    for sec in ('.text','.rdata','.data','.rsrc','.detour'):
        b,sp=raw_span(sec)
        seg=B[b:b+sp]
        i=0
        while True:
            i=seg.find(pat,i)
            if i<0: break
            c[sec]+=1; addrs.append((sec,b+i)); i+=1
    return c,addrs
for t in (0x410580,0x410590,0x4105a0):
    c,ad=occ(t)
    print('   0x%x : %s total=%d'%(t,dict(c),sum(c.values())))
    if t==0x4105a0: print('     addr', [(s,hex(a)) for s,a in ad])
