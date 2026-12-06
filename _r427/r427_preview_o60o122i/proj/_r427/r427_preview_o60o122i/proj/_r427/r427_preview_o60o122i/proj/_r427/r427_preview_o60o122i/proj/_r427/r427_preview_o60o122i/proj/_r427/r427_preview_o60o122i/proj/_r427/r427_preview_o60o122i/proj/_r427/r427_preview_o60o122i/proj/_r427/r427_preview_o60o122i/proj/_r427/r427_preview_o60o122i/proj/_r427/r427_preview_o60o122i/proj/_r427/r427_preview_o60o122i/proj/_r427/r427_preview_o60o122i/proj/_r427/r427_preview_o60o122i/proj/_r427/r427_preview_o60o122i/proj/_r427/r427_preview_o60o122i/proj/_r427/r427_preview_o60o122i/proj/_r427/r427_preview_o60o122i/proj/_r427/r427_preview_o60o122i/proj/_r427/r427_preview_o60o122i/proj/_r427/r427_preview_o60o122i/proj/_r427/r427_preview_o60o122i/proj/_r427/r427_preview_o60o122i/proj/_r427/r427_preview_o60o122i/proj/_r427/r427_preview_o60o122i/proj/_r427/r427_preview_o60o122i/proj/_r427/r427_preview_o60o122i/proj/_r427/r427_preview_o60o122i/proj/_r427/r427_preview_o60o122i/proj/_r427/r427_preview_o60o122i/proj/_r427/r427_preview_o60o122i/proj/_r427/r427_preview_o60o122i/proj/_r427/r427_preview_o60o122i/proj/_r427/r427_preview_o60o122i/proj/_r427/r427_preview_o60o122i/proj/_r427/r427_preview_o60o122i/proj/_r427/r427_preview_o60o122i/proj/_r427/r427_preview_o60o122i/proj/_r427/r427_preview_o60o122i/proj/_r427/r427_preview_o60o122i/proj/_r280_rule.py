# -*- coding: utf-8 -*-
"""R280 m31: symbols.json vtable_va 的选择律。
H3: vtable_va = 该类全部视图(COL+4)中槽数最大者，并列取地址最小。
H4: vtable_va = 该类 mdisp==0 视图。
两条都可失败；统计命中/反例，并单列 AircraftClass 与 Locomotion 家族的落点。"""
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
bychd=collections.defaultdict(list)
for vt,c in VT.items(): bychd[COLS[c]['chd']].append((COLS[c]['mdisp'],vt,runlen(vt)))
S=json.load(open('out/reverse/symbols.json'))['classes']
h3=h3b=h4=h4b=0; ex3=[]; ex4=[]
for name,a in S.items():
    vt=a.get('vtable_va')
    if not vt: continue
    vti=int(vt,16); c=dw(vti-4)
    if c not in COLS: continue
    grp=bychd[COLS[c]['chd']]
    mx=max(n for _,_,n in grp)
    cand=[ (m,v,n) for m,v,n in grp if n==mx ]
    best=min(cand,key=lambda x:x[1])
    if vti==best[1]: h3+=1
    else:
        h3b+=1
        if len(ex3)<8: ex3.append((name,vt,'maxslots=%d'%mx,'best=%s'%hex(best[1]),'viewslot=%d'%runlen(vti)))
    zero=[v for m,v,n in grp if m==0]
    if zero and vti==zero[0]: h4+=1
    else:
        h4b+=1
        if len(ex4)<8: ex4.append((name,vt,[hex(z) for z in zero],'haszero=%s'%bool(zero)))
p('R0 classes with vtable_va resolvable',h3+h3b)
p('R1 H3 (max-slot view, tie->min addr):',h3,'counterexamples',h3b)
for e in ex3: p('    ',e)
p('R2 H4 (mdisp==0 view):',h4,'counterexamples',h4b)
for e in ex4: p('    ',e)
for nmx in ('AircraftClass','DriveLocomotionClass','LocomotionClass','MouseClass','TabClass','ScrollClass'):
    a=S.get(nmx)
    if not a: continue
    vti=int(a['vtable_va'],16); c=dw(vti-4)
    grp=sorted(bychd[COLS[c]['chd']])
    p('R3 %s symbols.vt=%s slots=%d | views=%s'%(nmx,a['vtable_va'],runlen(vti),[(m,hex(v),n) for m,v,n in grp]))
open('_r280/rule.txt','w').write('\n'.join(P)+'\n')
