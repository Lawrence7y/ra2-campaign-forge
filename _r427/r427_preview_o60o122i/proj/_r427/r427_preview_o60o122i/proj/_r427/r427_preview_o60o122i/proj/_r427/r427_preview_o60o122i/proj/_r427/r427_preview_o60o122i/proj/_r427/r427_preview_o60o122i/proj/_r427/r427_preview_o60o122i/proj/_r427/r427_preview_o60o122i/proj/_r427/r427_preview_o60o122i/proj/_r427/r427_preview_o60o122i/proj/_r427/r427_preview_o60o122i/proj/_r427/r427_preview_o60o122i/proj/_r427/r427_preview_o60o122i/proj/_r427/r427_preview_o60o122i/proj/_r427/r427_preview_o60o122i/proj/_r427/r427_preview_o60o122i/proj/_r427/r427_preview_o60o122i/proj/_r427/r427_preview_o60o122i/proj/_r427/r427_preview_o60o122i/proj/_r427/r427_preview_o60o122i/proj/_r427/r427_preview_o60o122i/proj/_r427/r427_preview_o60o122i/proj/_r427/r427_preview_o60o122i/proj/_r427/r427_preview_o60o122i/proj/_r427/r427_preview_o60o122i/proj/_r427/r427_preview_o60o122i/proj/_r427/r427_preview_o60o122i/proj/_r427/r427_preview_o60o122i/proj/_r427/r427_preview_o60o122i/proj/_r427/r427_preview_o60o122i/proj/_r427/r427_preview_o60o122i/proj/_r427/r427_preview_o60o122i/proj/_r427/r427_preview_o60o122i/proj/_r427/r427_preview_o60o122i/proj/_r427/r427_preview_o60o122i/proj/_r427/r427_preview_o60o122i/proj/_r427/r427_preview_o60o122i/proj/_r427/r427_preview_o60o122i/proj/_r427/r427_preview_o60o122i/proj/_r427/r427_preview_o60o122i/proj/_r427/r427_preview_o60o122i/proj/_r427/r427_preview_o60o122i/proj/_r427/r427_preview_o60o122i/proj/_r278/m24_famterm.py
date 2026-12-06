# -*- coding: utf-8 -*-
"""R278 m24: terminator classification for the 13 (27,...) and 25 (24,...) exact families."""
import sys,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,SECS
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
def cstr(va,n=140):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def tdn(td): return cstr(td+8,140) if (td and td%4==0 and u32(td)==0x7f9594) else None
def chd_ok(p):
    if p is None or p%4: return False
    n=u32(p+8); pb=u32(p+0xc)
    if n is None or pb is None or not (1<=n<=80): return False
    b0=u32(pb); return b0 is not None and tdn(u32(b0)) is not None
def col_ok(c): return c is not None and c%4==0 and tdn(u32(c+0xc)) is not None and chd_ok(u32(c+0x10))
COLS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-0x14,4):
        if col_ok(va): COLS[va]=tdn(u32(va+0xc))
fam=collections.defaultdict(dict)
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-4,4):
        v=u32(va)
        if v in COLS:
            T=va+4; n=0
            while n<500 and intext(u32(T+4*n)): n+=1
            fam[COLS[v]][u32(v+4)]=(T,n,u32(T+4*n))
def cls(base):
    return sorted([c for c,v in fam.items() if v.get(0,(0,0,0))[1]==base and v.get(4,(0,0,0))[1]==6
                   and v.get(8,(0,0,0))[1]==1 and v.get(12,(0,0,0))[1]==1 and set(v)=={0,4,8,12}])
for base,tag in ((27,'27'),(24,'24')):
    lst=cls(base)
    P('=== family %s : %d classes ==='%(tag,len(lst)))
    cats=collections.Counter()
    for c in lst:
        T,n,term=fam[c][0]
        if term in COLS: k='nextCOL:'+COLS[term]
        elif term==0: k='zero'
        else: k='other'
        cats['col' if term in COLS else ('zero' if term==0 else 'other')]+=1
        P('   %-40s T0=%s term@%s=%s  %s'%(c,hex(T),hex(T+4*n),hex(term) if term is not None else None,k))
    P('   category totals: '+str(dict(cats)))
open('/home/t628/projects/ra2-campaign-forge/_r278/m24_famterm.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
