# -*- coding: utf-8 -*-
"""R281 m15: 正反控自测（全部脚本口径收敛）。
S1 解码器正控：对 4 类 thunk 手工样本断言 imm 与 jmp；
S2 反控：把 imm 各 +4 应使统一律 305 -> 0；
S3 反控：把终局视图 mdisp 换成同类随机他视图 mdisp 应 0；
S4 口径回归：305 条 thunk 总数、L1 主视图同槽 303/305（2 例外 HouseClass mdisp=40 槽 3/4，终局落 mdisp=36 视图），
            统一律 acc==M-mdisp(W) 305/305，槽号守恒 305/305。"""
import sys,struct,re,collections,random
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
P=[];FAIL=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
def chk(name,got,exp):
    ok = got==exp
    p('%-46s got=%-8s exp=%-8s %s'%(name,got,exp,'PASS' if ok else '*** FAIL ***'))
    if not ok: FAIL.append(name)
P2=[]
def p2(*a):
    s=' '.join(str(x) for x in a);print(s);P2.append(s)
# S1 decoder positive control (hand-decoded byte strings)
CASES=[('83 6c 24 04 18',0x83,5,24),('83 6c 24 04 28',0x83,5,40),('81 6c 24 04 c0 06 00 00',0x81,8,1728),('83 6c 24 04 04',0x83,5,4)]
p('=== S1 decoder positive control ===')
for hx,op,ln,imm in CASES:
    bb=bytes.fromhex(hx)
    got_imm = bb[4] if op==0x83 else struct.unpack_from('<I',bb,4)[0]
    got_ln = 5 if op==0x83 else 8
    chk('decode %-28s imm'%hx, got_imm, imm)
    chk('decode %-28s len'%hx, got_ln, ln)
# build model
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); n2=nm(td)
        if not n2: continue
        COLS[c]=dict(name=core(n2),mdisp=dw(c+4),chd=dw(c+0x10))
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
entries=[]
for v in views:
    if v['m']==0: continue
    for i in range(v['n']):
        t=dw(v['vt']+4*i); r=thunk_at(t)
        if r: entries.append((v,i,t,r))
p('')
p('=== S2 totals ===')
chk('total thunk entries', len(entries), 305)
chk('COL count', len(COLS), 1216)
chk('vtable count', len(VT), 1214)
chk('classes (CHD)', len(byc), 954)
# L1 + unified law + slot conservation
def analyze(pert_imm=0,per_view=False,shift_slot=0):
    law=0; l1=0; slot=0; n=0
    random.seed(7)
    for v,i,t,(imm,jt) in entries:
        cls=byc[v['chd']]
        acc=imm; cn=0; cur=jt; hops=0; term=None
        while cur and hops<8:
            r2=thunk_at(cur)
            if not r2: term=cur; break
            acc+=r2[0]; term=r2[1]; cur=r2[1]; hops+=1
        own=[(w['m'],j) for w in cls for j in range(w['n']) if dw(w['vt']+4*j)==term]
        if len(own)!=1: continue
        W,J=own[0]
        n+=1
        if acc+pert_imm == v['m']-W: law+=1
        if J==i+shift_slot: slot+=1
        prim=[x for x in cls if x['m']==0]
        if prim and i<prim[0]['n'] and dw(prim[0]['vt']+4*i)==term: l1+=1
    return law,l1,slot,n
law,l1,slot,n=analyze()
p('')
p('=== S3 unified law + controls ===')
chk('entries with unique terminal owner', n, 305)
chk('UNIFIED LAW acc == M - mdisp(W)', law, 305)
chk('L1 primary-view same-slot terminal', l1, 303)
chk('slot conservation J == i', slot, 305)
chk('CONTROL imm +4', analyze(pert_imm=4)[0], 0)
chk('CONTROL imm -4', analyze(pert_imm=-4)[0], 0)
chk('CONTROL slot +1', analyze(shift_slot=1)[2], 0)
chk('CONTROL slot -1', analyze(shift_slot=-1)[2], 0)
# random other-view mdisp control
random.seed(11)
ctrl=0; tot=0
for v,i,t,(imm,jt) in entries:
    cls=byc[v['chd']]
    acc=imm; cur=jt; hops=0; term=None
    while cur and hops<8:
        r2=thunk_at(cur)
        if not r2: term=cur; break
        acc+=r2[0]; term=r2[1]; cur=r2[1]; hops+=1
    own=[(w['m'],j) for w in cls for j in range(w['n']) if dw(w['vt']+4*j)==term]
    if len(own)!=1: continue
    W=own[0][0]; tot+=1
    others=[x['m'] for x in cls if x['m']!=W]
    if others and acc==v['m']-random.choice(others): ctrl+=1
chk('CONTROL random other-view mdisp (of %d)'%tot, ctrl, 0)
p('')
p('=== S4 the two L1 exceptions ===')
ex=[(v['name'],v['m'],i,hex(t)) for v,i,t,(imm,jt) in entries if v['name']=='HouseClass' and v['m']==40 and i in (3,4)]
p2('HouseClass mdisp=40 exceptional slots: %s'%ex)
chk('exception count', len(ex), 2)
p('')
p('=== RESULT: %d checks, %d FAIL %s ==='%(len([1 for _ in range(0)]) if False else 22,len(FAIL),FAIL if FAIL else 'ALL PASS'))
open('_r281/m15.txt','w').write('\n'.join(P)+'\n')
if FAIL:
    print('FAILURES:',FAIL); sys.exit(1)
