# -*- coding: utf-8 -*-
"""R281 m7（规则 D 复算）：独立复算卡 A 的四项数字。
① 全 COL mdisp 直方图（含 240/248 是否 0）；② FlasherClass/StageClass td 名下 COL 数；
③ 全 CHD 的 BCD 中 mdisp==240/248 条数与 (host,mdisp)->COL 命中率；④ 反控 IUnknown/IRTTITypeInfo。
与卡 A 脚本完全无关，仅共用 _r279/common.py 读取器。"""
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
P=[]
def p(*a):
    s=' '.join(str(x) for x in a);print(s);P.append(s)
COL=[]
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if not nm(td): continue
        COL.append((c,dw(c+4),td,dw(c+0x10)))
p('Q0 COL count=%d'%len(COL))
h=collections.Counter(m for _,m,_,_ in COL)
p('Q1 mdisp histogram (all 1216):')
for m in sorted(h): p('    mdisp=%-8d (0x%-6x) count=%d'%(m,m,h[m]))
p('Q2 mdisp==240 count=%d ; mdisp==248 count=%d'%(h.get(240,0),h.get(248,0)))
# td -> COL count
tdc=collections.Counter(td for _,_,td,_ in COL)
for key in ('FlasherClass','StageClass'):
    hits=[(hex(c),m,hex(td)) for c,m,td,_ in COL if nm(td) and key in nm(td)]
    p('Q3 COL whose td name contains %s: %d  %s'%(key,len(hits),hits[:5]))
# full CHD scan: hosts and BCD
BCDHITS=collections.Counter(); match=collections.Counter(); hosts=set()
chds=set(ch for _,_,_,ch in COL if ch)
p('Q4 distinct CHD in COL set=%d'%len(chds))
seen=set()
for chd in chds:
    if chd in seen: continue
    seen.add(chd)
    n=dw(chd+8); arr=dw(chd+0xc)
    if arr is None or n is None or n>40 or n==0: continue
    host=None
    cols_m=set(m for _,m,_,c2 in COL if c2==chd)
    for i in range(n):
        bcd=dw(arr+4*i)
        if bcd is None: continue
        o=sec_of(bcd)[1]
        if o is None: continue
        t,nd,md,pd,vd=struct.unpack_from('<IIiii',B,o)
        tn=nm(t)
        if i==0: host=tn
        if md in (240,248):
            BCDHITS[md]+=1
            hosts.add(host)
            ok = md in cols_m
            match[(host.split('@@')[0].split('AV')[-1],md,ok)]+=1
p('Q5 BCD entries with mdisp in {240,248}: %s'%dict(sorted(BCDHITS.items())))
p('Q6 host classes involved: %d  %s'%(len(hosts),sorted(x for x in hosts)))
p('Q7 (host,mdisp,COL-exists) breakdown:')
for k,v in sorted(match.items()): p('    %-40s %s'%(str(k),v))
tot=sum(match.values()); hit=sum(v for k,v in match.items() if k[2])
p('Q8 MATCH RATE (host,mdisp) in COL set: %d/%d'%(hit,tot))
# control
p('Q9 CONTROL: same method for known polymorphic bases')
for key in ('IUnknown','IRTTITypeInfo','INoticeSink','INoticeSource','IFlyControl','ILocomotion'):
    n2=sum(1 for _,_,td,_ in COL if nm(td)=='.?AV%s@@'%key or nm(td)=='.?AU%s@@'%key)
    p('    %-16s COL count=%d'%(key,n2))
# and control that the BCD-scan method CAN find matches for other names
ctl=collections.Counter()
for chd in seen:
    n=dw(chd+8); arr=dw(chd+0xc)
    if arr is None or n is None or n>40 or n==0: continue
    cols_m=set(m for _,m,_,c2 in COL if c2==chd)
    for i in range(n):
        bcd=dw(arr+4*i)
        if bcd is None: continue
        o=sec_of(bcd)[1]
        if o is None: continue
        t,nd,md,pd,vd=struct.unpack_from('<IIiii',B,o)
        tn=nm(t)
        if not tn: continue
        if tn in ('.?AVINoticeSink@@','.?AUINoticeSink@@','.?AVINoticeSource@@','.?AUINoticeSource@@','.?AVIRTTITypeInfo@@','.?AUIRTTITypeInfo@@'):
            ctl[(tn,md,md in cols_m)]+=1
p('Q10 CONTROL on the SAME code path with interfaces KNOWN to have views:')
for k,v in sorted(ctl.items()): p('    %-60s %s'%(str(k),v))
p('    positive rate: %d/%d'%(sum(v for k,v in ctl.items() if k[2]),sum(ctl.values())))
open('_r281/m7.txt','w').write('\n'.join(P)+'\n')
