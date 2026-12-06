# -*- coding: utf-8 -*-
"""R279 m14: 细化律 —— 次视图槽里 thunk 的立即数必须落在**同一类自己的视图偏移集合**内。
m12 得 303/305 严格相等，2 条违例都在 HouseClass 的 0x7ea80c（mdisp 40），imm=4；
HouseClass 自己确有 mdisp=4 的视图 0x7ea884 ⇒ 应可被「类内视图偏移集合」吸收。
本轮逐条验证并给违例清单。反控：把同一批 thunk 的 imm 与**随机另一类**的视图偏移集合比，
命中率应显著下降。"""
import sys,struct,collections,re,random
sys.path.insert(0,'_r279')
from common import B,sec_of,dw,raw_span
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s,flush=True); OUT.append(s)
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
TIVFT=0x7f9594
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
def runlen(vt,limit=4000):
    n=0
    while n<limit:
        v=dw(vt+4*n)
        if v is None or sec_of(v)[0]!='.text': break
        n+=1
    return n
def thunk(f):
    nm,o=sec_of(f)
    if o is None: return None
    raw=B[o:o+6]
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24: return struct.unpack_from('<i',B,o+4)[0]
    if raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24: return struct.unpack_from('<b',B,o+4)[0]
    if raw[0]==0x81 and raw[1]==0xe9: return struct.unpack_from('<i',B,o+2)[0]
    if raw[0]==0x83 and raw[1]==0xe9: return struct.unpack_from('<b',B,o+2)[0]
    return None
# per COL: the class's own view offset set = offsets of ALL COLs sharing the same td
bytd=collections.defaultdict(list)
for c,v in COLS.items(): bytd[v['td']].append(v['off'])
p('P0 distinct type_descriptors',len(bytd))
rows=[]
for v in sorted(VTS):
    col=VTS[v]; mdisp=COLS[col]['off']
    if mdisp==0: continue
    n=runlen(v)
    for k in range(n):
        f=dw(v+4*k)
        if not f: continue
        t=thunk(f)
        if t is None: continue
        rows.append((v,col,mdisp,k,f,t))
p('P1 thunk entries in secondary vtables',len(rows))
eq=sum(1 for r in rows if r[5]==r[2])
inclass=sum(1 for r in rows if r[5] in set(bytd[COLS[r[1]]['td']]))
p('P2 imm == that table mdisp:',eq,'=%.2f%%'%(100.0*eq/len(rows)))
p('P3 imm in the SAME td view-offset set:',inclass,'=%.2f%%'%(100.0*inclass/len(rows)))
bad=[r for r in rows if r[5] not in set(bytd[COLS[r[1]]['td']])]
p('P4 violations of P3:',len(bad))
for r in bad[:20]: p('   vt',hex(r[0]),'COL',hex(r[1]),COLS[r[1]]['name'],'mdisp',r[2],'slot',r[3],'target',hex(r[4]),'imm',r[5])
# control: random other td's offset set
random.seed(279)
tds=list(bytd)
hits=[]
for _ in range(200):
    okc=0
    for r in rows:
        td=random.choice(tds)
        if r[5] in set(bytd[td]): okc+=1
    hits.append(okc)
hits.sort()
p('P5 control: random-other-td offset set命中数 min/med/max',hits[0],hits[len(hits)//2],hits[-1],'| observed',inclass)
# distribution of imm values
p('P6 thunk imm histogram',dict(sorted(collections.Counter(r[5] for r in rows).items())))
open('_r279/m14.txt','w').write('\n'.join(OUT)+'\n')
