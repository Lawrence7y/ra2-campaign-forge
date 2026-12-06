# -*- coding: utf-8 -*-
"""R278 m03: all AbstractTypeClass / AbstractClass COLs + CHD decode + which vtables own them."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,in_text
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
def cstr(va,n=90):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def col(c):
    return dict(col=c,a0=u32(c),off=u32(c+4),a8=u32(c+8),ptd=u32(c+0xc),pchd=u32(c+0x10),a14=u32(c+0x14),a18=u32(c+0x18),name=cstr((u32(c+0xc) or 0)+8,90))
def chd(p):
    n=u32(p+8); pbca=u32(p+0xc); acc=[]
    for i in range(min(n or 0,16)):
        bp=u32(pbca+4*i)
        offd=u32(bp+0x10) if bp else None
        acc.append((cstr((u32(bp)+8) if bp else 0,60),offd))
    return n,pbca,acc
P('=== A five AbstractTypeClass COLs ===')
for c in (0x7fb178,0x7fb190,0x7fb1a8,0x7fb1b4,0x7fb210,0x7fb260):
    d=col(c); P(hex(c), d)
P('=== B CHD 0x7fb200 (AbstractTypeClass) ===')
P(chd(0x7fb200))
P('=== C AbstractClass COLs (from table 0x7e1ef4 own COL and siblings) ===')
for c in (0x7faf78,0x7faf88,0x7faf90,0x7faf98,0x7fafa0,0x7fafa8,0x7fafb0,0x7fafb8,0x7fafc0,0x7fafc8,0x7fafd8,0x7faff0,0x7fb008):
    d=col(c)
    if d['name']: P(hex(c), d)
P('=== D who points at COL 0x7fb1b4 / 0x7fb178 / 0x7e1ef4-window COLs (dword scan in .rdata) ===')
import struct
def find_u32(val):
    pat=struct.pack('<I',val); r=[]; i=_data.find(pat)
    while i>=0 and len(r)<40:
        r.append(i); i=_data.find(pat,i+1)
    # map to va
    import pefile
    pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe',fast_load=True)
    IB=pe.OPTIONAL_HEADER.ImageBase; vas=[]
    for off in r:
        for s in pe.sections:
            if s.PointerToRawData<=off<s.PointerToRawData+s.SizeOfRawData:
                vas.append(IB+s.VirtualAddress+(off-s.PointerToRawData)); break
    return vas
for v in (0x7fb1b4,0x7fb178):
    P(hex(v),'ptrs at', [hex(x) for x in find_u32(v)])
P('=== E table windows around AbstractClass views: 0x7e1ed0..0x7e1f30 with [T-4] rule ===')
for t in (0x7e1ed8,0x7e1ee0,0x7e1ee8,0x7e1eec,0x7e1ef4,0x7e1f10,0x7e1f14,0x7e1f24,0x7e1f2c):
    P('T=',hex(t),'[T-4]=',hex(u32(t-4)) if u32(t-4) is not None else None, 'slots:', [hex(u32(t+4*i)) for i in range(4) if u32(t+4*i) is not None])
open('/home/t628/projects/ra2-campaign-forge/_r278/m03_cols.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
