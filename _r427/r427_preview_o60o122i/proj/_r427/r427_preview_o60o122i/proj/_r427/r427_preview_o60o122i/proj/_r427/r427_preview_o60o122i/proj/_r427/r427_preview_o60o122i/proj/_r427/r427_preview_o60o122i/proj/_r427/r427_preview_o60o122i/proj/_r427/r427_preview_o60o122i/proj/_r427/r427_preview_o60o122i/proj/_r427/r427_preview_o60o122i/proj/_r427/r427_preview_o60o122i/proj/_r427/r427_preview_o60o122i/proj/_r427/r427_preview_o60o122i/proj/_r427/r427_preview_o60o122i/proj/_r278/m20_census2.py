# -*- coding: utf-8 -*-
"""R278 m20: refine the offset-0 terminator census categories + list the 24-family (26 found vs 25 earlier)."""
import sys,collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,rd,SECS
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
def tdname(td):
    if td is None or td%4: return None
    if u32(td)!=0x7f9594: return None
    s=cstr(td+8,140)
    return s if (s and s.startswith('.?A')) else None
def chd_ok(p):
    if p is None or p%4: return False
    n=u32(p+8); pb=u32(p+0xc)
    if n is None or pb is None or not (1<=n<=80): return False
    b0=u32(pb); return b0 is not None and tdname(u32(b0)) is not None
def col_ok(c):
    if c is None or c%4: return False
    return tdname(u32(c+0xc)) is not None and chd_ok(u32(c+0x10))
COLS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-0x14,4):
        if col_ok(va): COLS[va]=tdname(u32(va+0xc))
TABS=[]
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-4,4):
        v=u32(va)
        if v in COLS:
            T=va+4; n=0
            while n<500 and intext(u32(T+4*n)): n+=1
            TABS.append((T,v,COLS[v],u32(v+4),n,u32(T+4*n),nm))
cat=collections.Counter(); details=collections.defaultdict(list)
for T,c,cls,off,n,term,nm in TABS:
    if off!=0: continue
    if term is None: k='none'
    elif term==0: k='zero'
    elif term in COLS: k='col'
    else:
        nmt,_,_,_,_=sec_of(term)
        if nmt=='.rdata': k='rdata_ptr'
        elif nmt=='.data': k='data_ptr'
        elif nmt=='.text': k='text_ptr'
        else: k='other_value'
    cat[k]+=1
    if k in ('rdata_ptr','data_ptr','other_value','none'): details[k].append((hex(T),cls,hex(term) if term is not None else None))
P('=== offset-0 terminator categories ===')
for k in sorted(cat): P('  %-12s %d'%(k,cat[k]))
P('=== samples ===')
for k in details:
    P(' ',k,len(details[k]),details[k][:8])
# 24-family listing with per-class table list
fam=collections.defaultdict(dict)
for T,c,cls,off,n,term,nm in TABS: fam[cls][off]=(T,n)
f24=[(cls,v) for cls,v in fam.items() if 0 in v and v[0][1]==24 and v.get(4,(0,0))[1]==6 and v.get(8,(0,0))[1]==1 and v.get(12,(0,0))[1]==1]
byname=sorted(f24,key=lambda x:x[1][0][0])
P('=== (0,24)(4,6)(8,1)(12,1) family : count=%d ==='%len(byname))
for cls,v in byname:
    P('  %-40s T0=%s T4=%s T8=%s T12=%s'%(cls,hex(v[0][0]),hex(v[4][0]) if 4 in v else '-',hex(v[8][0]) if 8 in v else '-',hex(v[12][0]) if 12 in v else '-'))
# check which of them are inside .text span of some other class table (i.e. false positives)
P('=== sanity: any T0 whose u32(T0-4) is not a COL? ===')
for cls,v in byname:
    c=u32(v[0][0]-4)
    P('  %-40s u32(T-4)=%s col? %s'%(cls,hex(c) if c is not None else None, c in COLS))
open('/home/t628/projects/ra2-campaign-forge/_r278/m20_census2.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
