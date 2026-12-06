# -*- coding: utf-8 -*-
"""R280 m27: symbols.json 的 col_va 选择规则是什么？候选 H1: 该类全部 COL 中地址最小者。
可失败判据：对每个 with_col 类，比较 col_va 与 min(该类同 CHD 的 COL 地址)。H1 成立则 954/954 相等。
反控 H2: col_va == mdisp==0 的 COL。哪个假设解释 88 处不一致。"""
import sys,struct,re,json,collections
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
        COLS[c]=dict(td=td,name=core(tdn),mdisp=dw(c+4),chd=dw(c+0x10),sec=sn)
S=json.load(open('out/reverse/symbols.json'))['classes']
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
bychd=collections.defaultdict(list)
for c,v in COLS.items(): bychd[v['chd']].append(c)
h1=h2=h1bad=h2bad=0; both=0; ex=[]
for name,a in S.items():
    col=a.get('col_va')
    if not col: continue
    ci=int(col,16)
    v=COLS.get(ci)
    if v is None: continue
    grp=[c for c in bychd[v['chd']] if COLS[c]['name']==name]
    if not grp: grp=bychd[v['chd']]
    mn=min(grp); zero=[c for c in grp if COLS[c]['mdisp']==0]
    if ci==mn: h1+=1
    else:
        h1bad+=1
        if len(ex)<8: ex.append((name,hex(ci),COLS[ci]['mdisp'],'min',hex(mn),COLS[mn]['mdisp'],'zero',[hex(z) for z in zero]))
    if zero and ci==zero[0]: h2+=1
    elif zero: h2bad+=1
p('V0 classes with resolvable col_va',h1+h1bad)
p('V1 H1 (col_va == min-address COL of class):',h1,'  counterexamples:',h1bad)
for e in ex: p('    ',e)
p('V2 H2 (col_va == mdisp==0 COL):',h2,'  counterexamples:',h2bad)
# 关系：mdisp 与 COL 地址序
p('V3 within-class: is address order inverse to mdisp for classes with >1 view?')
mono=sum(1 for g in bychd.values() if len(g)>1)
asc=0;desc=0;mix=0
for g in bychd.values():
    if len(g)<2: continue
    s=sorted(g)
    ms=[COLS[c]['mdisp'] for c in s]
    if all(ms[i]>=ms[i+1] for i in range(len(ms)-1)): desc+=1
    elif all(ms[i]<=ms[i+1] for i in range(len(ms)-1)): asc+=1
    else: mix+=1
p('   groups>1',mono,'addr-asc mdisp-desc',desc,'addr-asc mdisp-asc',asc,'mixed',mix)
open('_r280/mincol.txt','w').write('\n'.join(P)+'\n')
