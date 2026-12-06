# -*- coding: utf-8 -*-
"""R281 m5: INoticeSink 在同一镜像内出现于两个不同 mdisp（8 与 21784）的成因。
可失败判据：若 21784 组三类的 BCD 里 INoticeSource(mdisp=12) 缺失或因基类链不同而位移不同，
则「接口 -> 固定位移」不成立，位移是类布局属性；若三类 BCD 与 78 类同构而只有位移不同，则反。"""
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
CHDC={}
def chd_of(chd):
    if chd in CHDC: return CHDC[chd]
    n=dw(chd+8); arr=dw(chd+0xc)
    if arr is None or n is None or n>40: CHDC[chd]=None; return None
    L=[]
    for i in range(n):
        bcd=dw(arr+4*i)
        if bcd is None: CHDC[chd]=None; return None
        o=sec_of(bcd)[1]
        if o is None: CHDC[chd]=None; return None
        t,nd,md,pd,vd=struct.unpack_from('<IIiii',B,o)
        L.append((i,core(nm(t)),md,nd))
    CHDC[chd]=L; return L
views=[(vt,c,COLS[c]['name'],COLS[c]['mdisp'],COLS[c]['chd'],runlen(vt)) for vt,c in VT.items()]
# A: BCD list of MouseClass/TabClass/ScrollClass vs a representative mdisp=8 class
p('Q0 full BCD list for the three 21784 classes and two reference mdisp=8 classes:')
want=set()
for vt,c,cn,M,chd,n in views:
    if M==21784: want.add(chd)
ref=[chd for vt,c,cn,M,chd,n in views if M==8][:2]
for chd in list(want)+ref:
    L=chd_of(chd)
    cname=[cn for vt,c,cn,M,ch2,n in views if ch2==chd and M==0]
    p('  CHD %s  class=%s  nBCD=%d'%(hex(chd),cname, len(L) if L else -1))
    for e in (L or []):
        p('     BCD%-2d %-28s mdisp=%-6d nd=%d'%e)
# B: does INoticeSource exist for the three?
p('')
p('Q1 do the three 21784 classes carry INoticeSource anywhere in BCD:')
for chd in want:
    L=chd_of(chd) or []
    p('   %s : %s'%(hex(chd),[(e[0],e[1],e[2]) for e in L if e[1] in ('INoticeSource','INoticeSink')]))
# C: which classes have INoticeSource in BCD but no COL at that mdisp
p('')
p('Q2 classes whose BCD declares INoticeSource/INoticeSink but COL set lacks that mdisp:')
cc=collections.Counter()
for chd in set(COLS[c]['chd'] for c in COLS):
    L=chd_of(chd) or []
    have=set(COLS[c]['mdisp'] for c in COLS if COLS[c]['chd']==chd)
    for e in L:
        if e[1] in ('INoticeSource','INoticeSink') and e[2] not in have:
            cc[(e[1],e[2])]+=1
p('   ',dict(cc))
# D: 0x6d1770 vs 0x410580 semantics
p('')
p('Q3 the 21784 slot0 body 0x6d1770 full disasm vs 0x410580:')
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
for a0 in (0x6d1770,0x410580,0x410590):
    o=sec_of(a0)[1]
    p('   --- %s bytes %s'%(hex(a0),B[o:o+24].hex(' ')))
    for ad,sz,mn,op in list(md.disasm_lite(B[o:o+80],a0))[:10]:
        p('       %x %-8s %s'%(ad,mn,op))
        if mn.startswith('ret'): break
# E: is 0x6d1770 referenced by any vtable slot other than the 3?
allslots=collections.Counter()
for vt,c,cn,M,chd,n in views:
    for i in range(n): allslots[dw(vt+4*i)]+=1
for t in (0x6d1770,0x410580,0x410590):
    p('Q4 target %s appears in %d vtable slots total'%(hex(t),allslots.get(t,0)))
open('_r281/m5.txt','w').write('\n'.join(P)+'\n')
