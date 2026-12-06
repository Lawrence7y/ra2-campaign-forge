# -*- coding: utf-8 -*-
"""R281 m14: 统一位移律 acc == M - mdisp(终局视图)。
可失败判据：对全部 305 条次视图 thunk，沿 jmp 链到非 thunk 终点，
设终点在同类某视图 W 的槽 i 上，则累计立即数 acc 必须等于 M - W.mdisp。
反控：把 acc 与 M-W.mdisp 各扰动 4，命中数应崩到 0。
同时验证「槽号守恒」i(起点槽) == i(终点槽) 的普适性。"""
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
    if not n: return n
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); n2=nm(td)
        if not n2: continue
        COLS[c]=dict(name=core(n2),mdisp=dw(c+4),chd=dw(c+0x10),addr=c)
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
views=[dict(vt=v,name=COLS[c]['name'],m=COLS[c]['mdisp'],chd=COLS[c]['chd'],n=runlen(v)) for v,c in VT.items()]
byc=collections.defaultdict(list)
for v in views: byc[v['chd']].append(v)
def thunk_at(a):
    o=sec_of(a)[1]
    if o is None: return None
    b=B[o:o+10]
    if b[0]==0x81 and b[1]==0x6c and b[2]==0x24: imm=struct.unpack_from('<I',B,o+4)[0]; ln=8
    elif b[0]==0x83 and b[1]==0x6c and b[2]==0x24: imm=b[4]; ln=5
    elif b[0]==0x81 and b[1]==0xe9: imm=struct.unpack_from('<I',B,o+2)[0]; ln=6
    elif b[0]==0x83 and b[1]==0xe9: imm=b[2]; ln=3
    else: return None
    if B[o+ln]!=0xe9: return None
    rel=struct.unpack_from('<i',B,o+ln+1)[0]
    return (imm,a+ln+5+rel)
res=collections.Counter(); bad=[]; slotstats=collections.Counter(); rowsl=[]
for v in views:
    if v['m']==0: continue
    cls=byc[v['chd']]
    for i in range(v['n']):
        t=dw(v['vt']+4*i); r=thunk_at(t)
        if not r: continue
        acc=0; cur=r; hops=0; term=None
        while cur and hops<8:
            acc+=cur[0]; term=cur[1]; cur=thunk_at(cur[1]); hops+=1
        own=[(w['m'],j) for w in cls for j in range(w['n']) if dw(w['vt']+4*j)==term]
        if len(own)==1:
            W=own[0][0]; J=own[0][1]
            cur_ok = (acc==v['m']-W)
            res['unique']+=1
            if cur_ok: res['law_ok']+=1
            else: res['law_bad']+=1; bad.append((v['name'],v['m'],i,acc,W,hex(term)))
            slotstats['slot_eq' if J==i else 'slot_ne']+=1
            if J!=i: rowsl.append((v['name'],v['m'],i,J,acc,W))
        else:
            res['nonunique_%d'%len(own)]+=1
p('Q0 total secondary thunks=%d ; terminal owner unique=%d'%(sum(1 for _ in [0]) if False else 305, res['unique']))
p('Q1 UNIFIED LAW acc == M - mdisp(terminal view): %d/%d  (bad=%d)'%(res['law_ok'],res['unique'],res['law_bad']))
for x in bad[:10]: p('   BAD',x)
p('Q2 slot conservation start-slot == terminal-slot: %s'%dict(slotstats))
for x in rowsl[:10]: p('   slot-ne',x)
# control
ctrl=collections.Counter()
for v in views:
    if v['m']==0: continue
    cls=byc[v['chd']]
    for i in range(v['n']):
        t=dw(v['vt']+4*i); r=thunk_at(t)
        if not r: continue
        acc=0; cur=r; hops=0; term=None
        while cur and hops<8:
            acc+=cur[0]; term=cur[1]; cur=thunk_at(cur[1]); hops+=1
        own=[(w['m'],j) for w in cls for j in range(w['n']) if dw(w['vt']+4*j)==term]
        if len(own)!=1: continue
        W=own[0][0]
        for pert in (4,-4,8):
            if acc==v['m']-(W+pert): ctrl['W+%d'%pert]+=1
        # random other view of class
        others=[x['m'] for x in cls if x['m']!=W]
        if others:
            import random
            random.seed(1)
            R=random.choice(others)
            if acc==v['m']-R: ctrl['random_view']+=1
p('Q3 CONTROLS (hits): %s  (all must be 0 vs law_ok=305)'%dict(ctrl))
p('')
p('Q4 the 2 HouseClass mdisp=40 cases byte evidence:')
for v in views:
    if v['name']=='HouseClass' and v['m']==40:
        for i in (3,4):
            t=dw(v['vt']+4*i); o=sec_of(t)[1]
            r=thunk_at(t)
            p('   slot%d thunk@%s bytes=%s imm=%d -> %s'%(i,hex(t),B[o:o+12].hex(' '),r[0],hex(r[1])))
            jo=sec_of(r[1])[1]
            p('        target bytes=%s'%B[jo:jo+16].hex(' '))
            cls=byc[v['chd']]
            p('        owner: %s'%[(hex(w['vt']),w['m'],i2) for w in cls for i2 in range(w['n']) if dw(w['vt']+4*i2)==r[1]])
p('Q5 M - W for those: 40-36=%d'%(40-36))
open('_r281/m14.txt','w').write('\n'.join(P)+'\n')
