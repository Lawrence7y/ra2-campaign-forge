# -*- coding: utf-8 -*-
"""R279 m1: vtable header triple (vt-8 / vt-4 / vt) vs COL mdisp.
Question: is dword[vt-8] (MSVC offset-to-top) an INDEPENDENT 3rd evidence line for
R276 primary(954)/secondary(260) split, which previously rested on COL+4==0 and on
per-interface constant vfunc count?
All numbers measured, none assumed."""
import sys,struct,collections
sys.path.insert(0,'_r279')
from common import B,SECS,TIVFT,sec_of,dw,raw_span
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s); OUT.append(s)

import re
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n

COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
p('C0 census rebuild: COLs',len(COLS),'vtables',len(VTS),
  'names',len(set(c['name'] for c in COLS.values())))

# header triple
h0=collections.Counter(); rel=collections.Counter(); xtab=collections.Counter()
rows=[]
for vt,col in sorted(VTS.items()):
    o0=dw(vt-8); md=COLS[col]['off']
    if o0 is None: rel['unreadable']+=1; continue
    h0[o0]+=1
    sign=lambda x:'zero' if x==0 else ('pos' if x>0 else 'neg')
    if o0==0: r='h0==0'
    elif md!=0 and o0==(md & 0xffffffff): r='h0==mdisp'
    elif md!=0 and o0==((-md)&0xffffffff): r='h0==-mdisp'
    else: r='other'
    rel[r]+=1
    xtab[(('prim' if md==0 else 'sec'),r)]+=1
    rows.append((vt,col,o0,md,r,COLS[col]['name']))
p('C1 h0=dword[vt-8] histogram (top10)',h0.most_common(10))
p('C1 h0 distinct values',len(h0))
p('C2 relation of h0 to its COL mdisp',dict(rel))
p('C3 crosstab primary/secondary x relation',dict(sorted(xtab.items())))
others=[r for r in rows if r[4]=='other'][:25]
p('C4 first 25 "other" rows (vt, col, h0, mdisp, rel, name):')
for r in others: p('   ',hex(r[0]),hex(r[1]),hex(r[2]),r[3],r[4],r[5])

# slot counts: count .text dwords from vt until first non-.text
def nslots(vt,limit=400):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
sc=collections.Counter()
for vt in VTS: sc[nslots(vt)]+=1
p('C5 slot-count histogram (n slots until first non-.text dword)',sorted(sc.items())[:20],'... total distinct',len(sc))
minv=min(sc); p('C5 min slots',minv,'vtables with 0 slots',sc.get(0,0))

# controls
import random
random.seed(279)
fake=[]
base,span=raw_span('.rdata')
cands=[a for a in range(base,base+span-4,4)]
picks=random.sample(cands,1214)
c1=c2=0
for x in picks:
    if dw(x-4) in COLS and dw(x) is not None and sec_of(dw(x))[0]=='.text': c1+=1
p('K1 random .rdata addr pretending to be vtable: satisfies (dword[x-4] is COL and dword[x] in .text) =',c1,'/',len(picks))
# shift control: use vt+4 as vtable
s1=0
for vt in VTS:
    if dw(vt) is not None and sec_of(dw(vt))[0]=='.text' and dw(vt+4-4) in COLS:
        pass
p('K2 shift(-4) control: dword[vt-8] treated as vt, check dword[(vt-8)-4] is COL :',
  sum(1 for vt in VTS if dw(vt-12) in COLS),'/',len(VTS))

open('_r279/m1.txt','w').write('\n'.join(OUT)+'\n')
