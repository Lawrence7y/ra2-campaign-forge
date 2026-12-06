# -*- coding: utf-8 -*-
"""R278 m04: image-wide COL census (.rdata scan) + vtables bound by [T-4]==COL + INotice* stubs."""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,in_text,SECS
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def cstr(va,n=120):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def tdname(td):
    if td is None: return None
    nm,va0,vs,raw,rawsz=sec_of(td)
    if nm is None: return None
    if u32(td)!=0: return None   # TypeDescriptor magic 0
    s=cstr(td+8,120)
    if s is None or not s.startswith('.?'): return None
    return s
def is_col(c):
    if c%4: return False
    td=u32(c+0xc); chd=u32(c+0x10)
    if td is None or chd is None: return False
    if tdname(td) is None: return False
    n=u32(chd+8); pbca=u32(chd+0xc)
    if n is None or pbca is None or not (1<=n<=60): return False
    # first BCD must have valid pTD
    bp=u32(pbca)
    if bp is None or tdname(u32(bp)) is None: return False
    return True
def colinfo(c):
    return dict(sig=u32(c),off=u32(c+4),cd=u32(c+8),td=u32(c+0xc),name=tdname(u32(c+0xc)),chd=u32(c+0x10))
def chdinfo(p):
    n=u32(p+8); pbca=u32(p+0xc); acc=[]
    for i in range(min(n,60)):
        bp=u32(pbca+4*i)
        acc.append((tdname(u32(bp)) if bp else None, u32(bp+4) if bp else None, u32(bp+8) if bp else None,
                    u32(bp+0xc) if bp else None, u32(bp+0x10) if bp else None, u32(bp+0x14) if bp else None))
    return dict(chd=p,sig=u32(p),attr=u32(p+4),n=n,pbca=pbca,bcd=acc)
# scan whole image
cands=[]
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-0x14,4):
        if is_col(va): cands.append((va,nm))
P('=== A total COL candidates:',len(cands))
# table finder: T where u32(T-4)==COL and run of text dwords
tab_by_col={}
for c,nm in cands:
    T=c+4
    # search u32==c in .rdata region (dwords)
    pass
# instead: scan all dwords for values equal to a COL address
colset={c:nm for c,nm in cands}
tabs=[]
for nm2,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-4,4):
        v=u32(va)
        if v in colset:
            T=va+4
            n=0
            while n<400 and intext(u32(T+4*n)): n+=1
            nxt=u32(T+4*n)
            tabs.append((T,v,n,nxt))
P('=== B vtable candidates (u32 at T-4 == COL):',len(tabs))
def runlen(T):
    n=0
    while n<400 and intext(u32(T+4*n)): n+=1
    return n,u32(T+4*n)
# group by class
from collections import defaultdict
bycls=defaultdict(list)
for T,c,n,nxt in tabs:
    i=colinfo(c)
    bycls[i['name']].append((T,i['off'],n,hex(nxt) if nxt is not None else None))
P('=== C classes mentioning Notice ===')
for k in sorted(bycls):
    if k and ('Notice' in k): P(k, [ (hex(t),o,n,x) for t,o,n,x in bycls[k] ])
P('=== D AbstractTypeClass / AbstractClass / CampaignClass entries ===')
for k in ('.?AVAbstractTypeClass@@','.?AVAbstractClass@@','.?AVCampaignClass@@'):
    P(k, [ (hex(t),o,n,x) for t,o,n,x in bycls.get(k,[]) ])
P('=== E CHD of 0x7fb200 with corrected PMD offset (mdisp at BCD+8) ===')
ci=chdinfo(0x7fb200)
P(ci['sig'],ci['attr'],ci['n'],hex(ci['pbca']))
for e in ci['bcd']: P('  ',e)
P('=== F all COLs named INoticeSink / INoticeSource ===')
for c,nm in cands:
    i=colinfo(c)
    if i['name'] in ('.?AVINoticeSink@@','.?AVINoticeSource@@','.?AUIRTTITypeInfo@@','.?AUIPersist@@','.?AUIPersistStream@@','.?AUIUnknown@@'):
        Ts=[(hex(t),o,n) for t,o,n,x in tabs if t==c+4]
        P(hex(c),i['name'],'off=',i['off'],'chd=',hex(i['chd']) if i['chd'] else None,'tab=',Ts)
P('=== G stub identities ===')
P('0x410580:',txt(0x410580,6)); P('0x410590:',txt(0x410590,6))
open('/home/t628/projects/ra2-campaign-forge/_r278/m04_colscan.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out[:120]))
print('...total lines',len(out))
