# -*- coding: utf-8 -*-
"""R278 m21: exact-pattern vs superset counts for both families (resolves 25 vs 26)."""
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
def tdname(td):
    if td is None or td%4: return None
    if u32(td)!=0x7f9594: return None
    s=cstr(td+8,140); return s if (s and s.startswith('.?A')) else None
def chd_ok(p):
    if p is None or p%4: return False
    n=u32(p+8); pb=u32(p+0xc)
    if n is None or pb is None or not (1<=n<=80): return False
    b0=u32(pb); return b0 is not None and tdname(u32(b0)) is not None
def col_ok(c):
    return c is not None and c%4==0 and tdname(u32(c+0xc)) is not None and chd_ok(u32(c+0x10))
COLS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-0x14,4):
        if col_ok(va): COLS[va]=tdname(u32(va+0xc))
fam=collections.defaultdict(dict)
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-4,4):
        v=u32(va)
        if v in COLS:
            T=va+4; n=0
            while n<500 and intext(u32(T+4*n)): n+=1
            fam[COLS[v]][u32(v+4)]=(T,n)
def report(label,base,extra_ok):
    exact=[];sup=[]
    for cls,v in fam.items():
        if v.get(0,(0,0))[1]!=base: continue
        if v.get(4,(0,0))[1]!=6 or v.get(8,(0,0))[1]!=1 or v.get(12,(0,0))[1]!=1: continue
        sup.append(cls)
        if set(v.keys())=={0,4,8,12}: exact.append(cls)
    P('=== %s base=%d : superset=%d exact=%d'%(label,base,len(sup),len(exact)))
    for cls in sorted(sup):
        v=fam[cls]
        P('   %-46s views=%s'%(cls,sorted(v.keys())))
    return exact,sup
e27,s27=report('27-family',27,True)
e24,s24=report('24-family',24,True)
P('=== conclusion: exact 27-family=%d, exact 24-family=%d ; supersets %d / %d'%(len(e27),len(e24),len(s27),len(s24)))
open('/home/t628/projects/ra2-campaign-forge/_r278/m21_fam27.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
