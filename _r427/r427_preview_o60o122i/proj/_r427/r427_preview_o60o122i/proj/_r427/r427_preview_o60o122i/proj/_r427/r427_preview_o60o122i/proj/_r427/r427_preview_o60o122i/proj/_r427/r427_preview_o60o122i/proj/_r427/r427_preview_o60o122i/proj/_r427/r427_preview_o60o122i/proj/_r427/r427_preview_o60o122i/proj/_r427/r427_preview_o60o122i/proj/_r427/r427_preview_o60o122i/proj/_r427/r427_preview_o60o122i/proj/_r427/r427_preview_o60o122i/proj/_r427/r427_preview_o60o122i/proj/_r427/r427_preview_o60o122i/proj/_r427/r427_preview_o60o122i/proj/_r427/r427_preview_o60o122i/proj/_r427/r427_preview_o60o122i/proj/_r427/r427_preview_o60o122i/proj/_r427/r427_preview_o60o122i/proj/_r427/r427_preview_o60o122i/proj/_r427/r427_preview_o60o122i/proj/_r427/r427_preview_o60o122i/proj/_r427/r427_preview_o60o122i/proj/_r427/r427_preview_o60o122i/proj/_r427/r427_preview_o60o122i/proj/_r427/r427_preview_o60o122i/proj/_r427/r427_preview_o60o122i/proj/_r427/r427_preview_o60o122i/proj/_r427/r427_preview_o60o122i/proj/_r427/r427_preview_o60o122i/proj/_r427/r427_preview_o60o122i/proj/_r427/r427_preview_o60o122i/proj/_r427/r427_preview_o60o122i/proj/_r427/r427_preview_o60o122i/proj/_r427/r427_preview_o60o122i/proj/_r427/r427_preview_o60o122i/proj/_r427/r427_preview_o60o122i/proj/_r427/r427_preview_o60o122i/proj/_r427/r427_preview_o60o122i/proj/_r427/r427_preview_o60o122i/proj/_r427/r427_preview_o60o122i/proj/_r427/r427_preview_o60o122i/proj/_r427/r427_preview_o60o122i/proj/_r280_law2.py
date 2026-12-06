# -*- coding: utf-8 -*-
"""R280 m21: 修正反控 + 按类汇总「thunk 槽号守恒」律。"""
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
byclass=collections.defaultdict(list)
for vt,c in VT.items():
    key=COLS[c]['chd'] or ('TDPTR',COLS[c]['td'])
    byclass[key].append((COLS[c]['mdisp'],vt,c))
def thunk_target(f):
    o=sec_of(f)[1]
    if o is None: return None
    raw=B[o:o+16]
    if raw[0]==0x81 and raw[1]==0x6c and raw[2]==0x24: i=8
    elif raw[0]==0x83 and raw[1]==0x6c and raw[2]==0x24: i=5
    elif raw[0]==0x81 and raw[1]==0xe9: i=6
    elif raw[0]==0x83 and raw[1]==0xe9: i=3
    elif raw[0]==0x81 and raw[1]==0x6e: i=7
    else: return None
    if B[o+i]==0xe9:
        return f+i+5+struct.unpack_from('<i',B,o+i+1)[0]
    return None
same=diff=0; TH=[]; viol=[]
for key,lst in byclass.items():
    mains=[(m,vt,c) for m,vt,c in lst if m==0]
    if not mains: continue
    mv=mains[0][1]; ms=[dw(mv+4*k) for k in range(runlen(mv))]
    for m,vt,c in lst:
        if m==0: continue
        for i in range(runlen(vt)):
            t=dw(vt+4*i); tg=thunk_target(t)
            if tg is None: continue
            TH.append((key,m,i,tg,COLS[c]['name'],ms))
            if i<len(ms) and ms[i]==tg: same+=1
            else: diff+=1; viol.append((COLS[c]['name'],m,i,hex(t),hex(tg),hex(ms[i]) if i<len(ms) else 'OOR'))
p('M0 thunk entries',len(TH),'slot-preserved',same,'violations',diff)
for v in viol: p('   V',v)
ctr=collections.Counter()
for key,m,i,tg,cn,ms in TH:
    for d in (1,2,3,7,-1):
        k=i+d
        if 0<=k<len(ms) and ms[k]==tg: ctr['shift%+d'%d]+=1
    ctr['TOTAL']+=1
p('M1 control: target==main[i+delta] counts',dict(ctr))
random_ctr=0; import random; random.seed(280)
for key,m,i,tg,cn,ms in TH:
    if not ms: continue
    if ms[random.randrange(len(ms))]==tg: random_ctr+=1
p('M2 control: target==main[random slot]',random_ctr,'of',len(TH))
p('M3 baseline expected if independent: ~%.2f'%(len(TH)/max(1,len(TH))*0+sum(1.0/max(1,len(ms)) for _,_,_,_,_,ms in TH if ms)))
# 按类汇总
per=collections.Counter()
for key,m,i,tg,cn,ms in TH: per[cn]+=1
p('M4 thunk entries per class (top 12)',per.most_common(12))
p('M5 classes carrying thunks',len(per))
open('_r280/law2.txt','w').write('\n'.join(P)+'\n')
