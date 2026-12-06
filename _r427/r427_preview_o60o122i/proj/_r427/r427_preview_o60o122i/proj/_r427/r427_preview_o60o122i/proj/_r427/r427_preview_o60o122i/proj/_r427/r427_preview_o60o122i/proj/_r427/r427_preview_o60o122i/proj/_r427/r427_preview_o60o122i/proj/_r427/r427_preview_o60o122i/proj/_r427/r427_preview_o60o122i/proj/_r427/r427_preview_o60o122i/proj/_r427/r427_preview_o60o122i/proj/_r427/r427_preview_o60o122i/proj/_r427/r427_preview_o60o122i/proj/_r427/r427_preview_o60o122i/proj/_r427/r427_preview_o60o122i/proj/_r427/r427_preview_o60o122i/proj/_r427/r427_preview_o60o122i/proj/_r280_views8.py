# -*- coding: utf-8 -*-
"""R280 m26: mdisp=8/12/21784 视图（R279 记 159 张，槽内无 thunk）到底是什么。
逐个视图 dumps 前 3 槽的起址与前 12 字节，检查是否为我上一个 thunk() 未覆盖的调整形态。"""
import sys,struct,re,collections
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
        COLS[c]=dict(td=td,name=core(tdn),mdisp=dw(c+4),chd=dw(c+0x10))
def runlen(vt,limit=4000):
    k=0
    while k<limit:
        v=dw(vt+4*k)
        if v is None or sec_of(v)[0]!='.text': break
        k+=1
    return k
VT={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base+4,base+span-4,4):
        c=dw(va-4)
        if c in COLS and va not in VT and dw(va) is not None and sec_of(dw(va))[0]=='.text':
            VT[va]=c
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
sel=[(vt,c) for vt,c in VT.items() if COLS[c]['mdisp'] in (8,12,21784)]
p('W0 views with mdisp in {8,12,21784}:',len(sel))
by=collections.Counter(COLS[c]['mdisp'] for vt,c in sel)
p('W1 by mdisp',dict(by))
slotcnt=collections.Counter()
for vt,c in sel: slotcnt[(COLS[c]['mdisp'],runlen(vt))]+=1
p('W2 (mdisp,slotcount) histogram',dict(sorted(slotcnt.items())))
p('W3 first 12 views detail:')
for vt,c in sorted(sel,key=lambda x:COLS[x[1]]['mdisp'])[:12]:
    n=runlen(vt); tg=[dw(vt+4*k) for k in range(n)]
    p('  %-22s mdisp=%-5d vt=%s slots=%d'%(COLS[c]['name'],COLS[c]['mdisp'],hex(vt),n))
    for k,t in enumerate(tg[:4]):
        o=sec_of(t)[1]; p('      slot%d %s  %s'%(k,hex(t),B[o:o+12].hex(' ') if o is not None else 'NOREAD'))
# aggregate head-byte signature of slot0/1/2 across these views
sig=collections.Counter()
for vt,c in sel:
    n=runlen(vt)
    for k in range(min(3,n)):
        t=dw(vt+4*k); o=sec_of(t)[1]
        sig[(COLS[c]['mdisp'],B[o:o+4].hex(' '))]+=1
p('W4 (mdisp, first4bytes) histogram top20',sig.most_common(20))
p('W5 AbstractClass all views:')
for vt,c in sorted(((vt,c) for vt,c in VT.items() if COLS[c]['name']=='AbstractClass'),key=lambda x:COLS[x[1]]['mdisp']):
    n=runlen(vt); p('   mdisp=%-6d vt=%s slots=%d tgts=%s'%(COLS[c]['mdisp'],hex(vt),n,[hex(dw(vt+4*k)) for k in range(min(4,n))]))
open('_r280/views8.txt','w').write('\n'.join(P)+'\n')
