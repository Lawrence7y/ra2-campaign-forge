# -*- coding: utf-8 -*-
import sys,struct,re
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
TIVFT=0x7f9594
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def nm(va):
    if va is None: return None
    n,o=sec_of(va)
    if o is None or o+0xd8>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); tdn=nm(td)
        if not tdn: continue
        COLS[c]=dict(name=core(tdn),mdisp=dw(c+4),chd=dw(c+0x10),td=td)
def runlen(vt,limit=4000):
    k=0
    while k<limit:
        v=dw(vt+4*k)
        if v is None or sec_of(v)[0]!='.text': break
        k+=1
    return k
for vt,c in sorted(((vt,c) for vt,c in ((va,dw(va-4)) for sn in ('.rdata','.data') for va in range(*((lambda b,s:(b+4,b+s-4))(raw_span(sn)[0],raw_span(sn)[1])))) if c in COLS),key=lambda x:x[0]):
    pass
res={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base+4,base+span-4,4):
        c=dw(va-4)
        if c not in COLS: continue
        if dw(va) is None or sec_of(dw(va))[0]!='.text': continue
        res[va]=c
for vt,c in res.items():
    if COLS[c]['mdisp']==8 and runlen(vt)==1:
        t=dw(vt)
        if t in (0x41bc30,0x522a60,0x746100):
            print('%s class=%s chd=%s td=%s slot0=%s'%(hex(vt),COLS[c]['name'],hex(COLS[c]['chd']),nm(COLS[c]['td']),hex(t)))
