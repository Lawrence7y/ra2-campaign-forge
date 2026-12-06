# -*- coding: utf-8 -*-
"""R278 m02: view-0 vtable run census + COL identity (fast, single command)."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,in_text
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
TEXT=(0x401000,0x7e038d)
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def cstr(va,n=80):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def colat(vt):
    c=u32(vt-4)
    if c is None: return None
    return dict(col=c,off=u32(c+4),ptd=u32(c+0xc),name=cstr((u32(c+0xc) or 0)+8,80),pchd=u32(c+0x10))
def run(vt,limit=200):
    """consecutive .text dwords"""
    n=0; vals=[]
    while n<limit:
        v=u32(vt+4*n)
        if not intext(v): break
        vals.append(v); n+=1
    return n,vals,u32(vt+4*n)
P('=== A run from 0x7e2000 ===')
n,vals,stop=run(0x7e2000)
P('slots=',n,'stop dword=',hex(stop) if stop is not None else None,'stop@',hex(0x7e2000+4*n))
P('COL of next?',colat(0x7e2000+4*n+4) if stop is not None else None)
P('COL of 0x7e2000 itself:',colat(0x7e2000))
for i,v in enumerate(vals):
    P(' slot%02d @%s = %s %s'%(i,hex(0x7e2000+4*i),hex(v),'0x4c9150' if v==0x4c9150 else ''))
P('=== B run from derived 0x7e4a28 ===')
n2,vals2,stop2=run(0x7e4a28)
P('slots=',n2,'stop dword=',hex(stop2) if stop2 is not None else None,'stop@',hex(0x7e4a28+4*n2))
P('COL of 0x7e4a28:',colat(0x7e4a28))
P('COL of 0x7e4a28+4*n2+4:',colat(0x7e4a28+4*n2+4) if stop2 is not None else None)
for i,v in enumerate(vals2):
    P(' slot%02d @%s = %s %s'%(i,hex(0x7e4a28+4*i),hex(v),'0x4c9150' if v==0x4c9150 else ''))
P('=== C sample bytes of 0x4c9150 ===')
P(txt(0x4c9150,8))
P('=== D other three abstract vtables runs (0x7e1fe4/0x7e1fdc/0x7e1fd4) ===')
for vt in (0x7e1fe4,0x7e1fdc,0x7e1fd4):
    k,vv,st=run(vt)
    P(hex(vt),'slots=',k,'vals=',[hex(x) for x in vv],'stop@',hex(vt+4*k),'=',hex(st) if st is not None else None)
    P('   next COL=',colat(vt+4*k+4) if st is not None else None)
P('=== E 0x7e1f24 / 0x7e1f2c COLs ===')
for vt in (0x7e1f24,0x7e1f2c):
    k,vv,st=run(vt)
    P(hex(vt),'slots=',k,'vals=',[hex(x) for x in vv],'ownCOL=',colat(vt),'stop@',hex(vt+4*k),'=',hex(st) if st is not None else None)
open('/home/t628/projects/ra2-campaign-forge/_r278/m02_vt0.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
