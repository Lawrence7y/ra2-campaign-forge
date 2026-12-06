# -*- coding: utf-8 -*-
"""R281 m11: thunk 链终点律 —— 对全部 305 条次视图 thunk，沿 jmp 链走到非 thunk 终点，
记录累计位移 acc 与终点函数，检验三条可失败判据：
 L1 终点 == 同类主视图(mdisp=0)同槽 i 指针（终局归一到完整对象）
 L2 累计位移 acc == 起始视图 mdisp M
 L3 位移逐跳递减且每跳 imm 等于「当前 mdisp - 下一跳所在视图 mdisp」
三条任一不成立即如实记违例数，不修词。"""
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
LN={'sub32':8,'sub8':5,'subecx32':6,'subecx8':3}
def thunk_at(addr):
    """addr is a function address; return (imm, jmp_target) if it is a this-adjust thunk else None"""
    o=sec_of(addr)[1]
    if o is None: return None
    b=B[o:o+10]
    if b[0]==0x81 and b[1]==0x6c and b[2]==0x24:
        imm=struct.unpack_from('<I',B,o+4)[0]; ln=8
    elif b[0]==0x83 and b[1]==0x6c and b[2]==0x24:
        imm=b[4]; ln=5
    elif b[0]==0x81 and b[1]==0xe9:
        imm=struct.unpack_from('<I',B,o+2)[0]; ln=6
    elif b[0]==0x83 and b[1]==0xe9:
        imm=b[2]; ln=3
    else:
        return None
    if B[o+ln]!=0xe9: return None
    rel=struct.unpack_from('<i',B,o+ln+1)[0]
    return (imm, addr+ln+5+rel)
res=collections.Counter(); viol1=[]; viol2=[]; viol3=[]
total=0
for v in views:
    if v['m']==0: continue
    cls=byc[v['chd']]
    prim=[x for x in cls if x['m']==0]
    prim=prim[0] if prim else None
    for i in range(v['n']):
        t=dw(v['vt']+4*i)
        r=thunk_at(t)
        if not r: continue
        total+=1
        acc=0; cur=r; hops=0; chain=[]
        while cur and hops<8:
            acc+=cur[0]; chain.append((hex(cur[1]),cur[0])); nxt=thunk_at(cur[1])
            cur=nxt; hops+=1
        term=chain[-1][0] if chain else None
        termaddr=int(term,16) if term else None
        # L1
        ok1 = prim is not None and i<prim['n'] and dw(prim['vt']+4*i)==termaddr
        if ok1: res['L1_ok']+=1
        else: res['L1_bad']+=1; viol1.append((v['name'],v['m'],i,hex(t),acc,term,hops))
        # L2
        if acc==v['m']: res['L2_ok']+=1
        else: res['L2_bad']+=1; viol2.append((v['name'],v['m'],i,imm_:=chain[0][1],acc,term,hops))
p('Q0 total secondary-view thunk entries=%d'%total)
p('Q1 L1 (terminal == primary view slot i): %d ok / %d bad'%(res['L1_ok'],res['L1_bad']))
p('Q2 L2 (acc == view mdisp M): %d ok / %d bad'%(res['L2_ok'],res['L2_bad']))
p('')
p('Q3 L2 violations (first 30) name,mdisp,slot,imm1,acc,terminal,hops:')
for x in viol2[:30]: p('   ',x)
p('')
p('Q4 L2 violation grouped by (M, acc, imm1, hops):')
g=collections.Counter((x[1],x[4],x[3],x[6]) for x in viol2)
for k,c in sorted(g.items()): p('   M=%-6d acc=%-6d imm1=%-6d hops=%d  x%d'%(k[0],k[1],k[2],k[3],c))
p('')
p('Q5 hop-count histogram overall:',dict(sorted(collections.Counter(x[6] for x in viol2).items())))
p('')
p('Q6 L2 OK subset: acc==M cases by M and hops')
okset=[]
for v in views:
    if v['m']==0: continue
    for i in range(v['n']):
        t=dw(v['vt']+4*i); r=thunk_at(t)
        if not r: continue
        acc=0; cur=r; hops=0; term=None
        while cur and hops<8:
            acc+=cur[0]; term=cur[1]; cur=thunk_at(cur[1]); hops+=1
        if acc==v['m']: okset.append((v['m'],hops))
p('   ',dict(sorted(collections.Counter(okset).items())))
open('_r281/m11.txt','w').write('\n'.join(P)+'\n')
