# -*- coding: utf-8 -*-
"""R281 m9: 律 T 剩余 21 条 by-case 定性 + 律 T 的严格表述边界。
可失败判据：若这 21 条的 jmp 目标落在「同类某视图槽 i」之外（例如直跳基类实现或落 .text 非槽地址），
则律 T 需要加限定词「目标视图 mdisp==M-a 且该视图存在」；若 21 条都能归约到同一形态，
则律 T 可写为「jmp 目标 = 同类中 mdisp 最小的视图槽 i」。"""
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
views=[dict(vt=v,col=c,name=COLS[c]['name'],m=COLS[c]['mdisp'],chd=COLS[c]['chd'],n=runlen(v)) for v,c in VT.items()]
byc=collections.defaultdict(list)
for v in views: byc[v['chd']].append(v)
def thunk(vt,i):
    t=dw(vt+4*i); o=sec_of(t)[1]
    if o is None: return None
    b=B[o:o+8]
    if b[0]==0x81 and b[1]==0x6c and b[2]==0x24: return ('sub32',struct.unpack_from('<I',B,o+4)[0],t)
    if b[0]==0x83 and b[1]==0x6c and b[2]==0x24: return ('sub8',b[4],t)
    if b[0]==0x81 and b[1]==0xe9: return ('subecx32',struct.unpack_from('<I',B,o+2)[0],t)
    if b[0]==0x83 and b[1]==0xe9: return ('subecx8',b[2],t)
    return None
LN={'sub32':8,'sub8':5,'subecx32':6,'subecx8':3}
def jmp_of(kind,t):
    o=sec_of(t)[1]; ln=LN[kind]
    if B[o+ln]!=0xe9: return None
    rel=struct.unpack_from('<i',B,o+ln+1)[0]
    return t+ln+5+rel
# all slot targets of a class, for reverse lookup
def slot_index(t,cls):
    hits=[]
    for w in cls:
        for i in range(w['n']):
            if dw(w['vt']+4*i)==t: hits.append((w['m'],i))
    return hits
unexplained=[]
stat=collections.Counter()
for v in views:
    if v['m']==0: continue
    cls=byc[v['chd']]
    for i in range(v['n']):
        r=thunk(v['vt'],i)
        if not r: continue
        kind,imm,t=r
        jt=jmp_of(kind,t)
        if jt is None: stat['no_jmp']+=1; unexplained.append((v['name'],v['m'],i,imm,hex(t),'no_jmp')); continue
        want=v['m']-imm
        cand=[x for x in cls if x['m']==want]
        if cand and i<cand[0]['n'] and dw(cand[0]['vt']+4*i)==jt:
            stat['exact']+=1; continue
        # generalized: jt appears somewhere as a slot target of this class
        si=slot_index(jt,cls)
        if si:
            # is it reachable as an unwrap of cand[i]?
            unw=False
            if cand:
                st=dw(cand[0]['vt']+4*i) if i<cand[0]['n'] else None
                if st is not None:
                    r2=thunk(cand[0]['vt'],i)
                    if r2 and jmp_of(r2[0],r2[2])==jt: unw=True
            stat['shared_unwrap' if unw else 'in_class_other_slot']+=1
            unexplained.append((v['name'],v['m'],i,imm,hex(t),'unwrap' if unw else 'inslot@%s'%si[:3]))
            continue
        stat['foreign']+=1
        unexplained.append((v['name'],v['m'],i,imm,hex(t),'FOREIGN target='+hex(jt)))
p('Q0 law-T classification over 305 thunk entries: %s'%dict(stat))
p('Q1 non-exact cases:')
for u in unexplained: p('   ',u)
open('_r281/m9.txt','w').write('\n'.join(P)+'\n')
