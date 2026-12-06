# -*- coding: utf-8 -*-
"""R280 m20: 判据「次视图槽 i 的 this 调整 thunk 一律跳到本类主表槽 i」。
这是 R279 结论（imm == mdisp）的独立第二判据：作用在 jmp 目标而非立即数上。
可失败：每个 thunk 记 (class, mdisp, slot i, jmptarget)，与同 CHD 的 mdisp==0 主表槽 i 比较。
反控：(a) 与主表槽 i 之外任意槽比较应低命中；(b) 无 CHD 的类单独统计。"""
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
# 1) COL structs
COLS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc); chd=dw(c+0x10)
        tdn=nm(td)
        if not tdn: continue
        COLS[c]=dict(td=td,name=core(tdn),mdisp=dw(c+4),chd=chd)
# 2) vtable preceded by pointer to a COL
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
        if c not in COLS: continue
        if dw(va) is None or sec_of(dw(va))[0]!='.text': continue
        if va in VT: continue
        VT[va]=c
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
p('L0 COLs',len(COLS),'vtables-with-COL-prefix',len(VT))
byclass=collections.defaultdict(list)
for vt,c in VT.items():
    m=COLS[c]['mdisp']; key=COLS[c]['chd'] or ('TDPTR',COLS[c]['td'])
    byclass[key].append((m,vt,c))
p('L1 classes',len(byclass))
def thunk_target(f):
    o=sec_of(f)[1]
    if o is None: return None
    # forms: 81 6c 24 dd imm32 ; 83 6c 24 dd imm8 ; 81 e9 imm32 ; 8b 44 24 04 + lea ... ; then e9 rel32 or c2
    i=0
    raw=B[o:o+16]
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24: i=8
    elif raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24: i=5
    elif raw[0]==0x81 and raw[1]==0xe9: i=6
    elif raw[0]==0x83 and raw[1]==0xe9: i=3
    elif raw[0]==0x81 and raw[1]==0x6e: i=7
    elif raw[0]==0x2b and raw[1]==0x44 and raw[2]==0x24: i=4   # sub eax,[esp+4]? placeholder
    else: return None
    if B[o+i]==0xe9:
        rel=struct.unpack_from('<i',B,o+i+1)[0]
        return f+i+5+rel
    return None
same=diff=nores=0; TH=[]
viol=[]
for key,lst in byclass.items():
    main={m:(vt,c) for m,vt,c in lst if m==0}
    if not main: continue
    mvt,mcol=main[0]
    mslots=[dw(mvt+4*i) for i in range(runlen(mvt))]
    for m,vt,c in lst:
        if m==0: continue
        n=runlen(vt)
        for i in range(n):
            t=dw(vt+4*i)
            tg=thunk_target(t)
            if tg is None: continue
            TH.append((key,m,i,t,tg))
            exp=mslots[i] if i<len(mslots) else None
            if exp is None: nores+=1; viol.append(('no-main-slot',key,m,i,t,tg)); continue
            if tg==exp: same+=1
            else: diff+=1; viol.append((COLS[c]['name'],m,i,hex(t),hex(tg),hex(exp)))
p('L2 thunk entries with resolvable jmp target',len(TH))
p('L3 slot-index preserved (tg == main[i])',same)
p('L4 violations',diff,'unresolved-exp',nores)
for v in viol[:20]: p('   V',v)
# 反控: tg == main[i+1] / main[i+2] / main[(i*7+3)%len]
ctr=collections.Counter()
for key,m,i,t,tg in TH:
    lst=byclass[key]; main={mm:(vv,cc) for mm,vv,cc in lst if mm==0}
    if 0 not in main: continue
    mv,mc=main[0]; ms=[dw(mv+4*k) for k in range(runlen(mv))]
    for name,k in (('i+1',i+1),('i+2',i+2),('i+7',i+7),('rev',len(ms)-1-i)):
        if 0<=k<len(ms) and ms[k]==tg: ctr[name]+=1
p('L5 control offsets matching counts',dict(ctr))
open('_r280/law.txt','w').write('\n'.join(P)+'\n')
