#!/usr/bin/env python3
# R285 m11: for all 46 command-class vtables (from RTTI), count slot5/slot6/slot0 overrides vs base 0x7ebe3c.
import capstone,pefile,struct,hashlib
b=open('ra2bench/gamemd.exe','rb').read(); pe=pefile.PE('ra2bench/gamemd.exe'); IB=0x400000
def off(va): return pe.get_offset_from_rva(va-IB)
def u32(va): return struct.unpack_from('<I',b,off(va))[0]
def cstr(va,n=128):
    r=b[off(va):off(va)+n].split(b'\x00')[0]
    try: return r.decode('ascii')
    except: return r.decode('latin1')
def rtti(vt):
    try:
        col=u32(vt-4); td=u32(col+12)
        return cstr(td+8)
    except Exception: return None
# registrations: reuse the 89-alloc table by scanning 0x532150 for inline vt writes + ctor calls; simplest: enumerate vtable candidates by scanning .rdata for COL-magic
# Instead: derive the 46 class tables from the known list printed by _r284b/m11.txt
import re
vts=[]
for line in open('_r284b/m11.txt'):
    m=re.search(r'vt ([0-9a-f]{8}) id',line)
    if m: vts.append(int(m.group(1),16))
vts=sorted(set(vts))
print('distinct vtables from R284 table:',len(vts))
base=0x7ebe3c
bslots=[u32(base+4*k) for k in range(9)]
print('base 0x7ebe3c slots',[('%d:%x'%(k,v)) for k,v in enumerate(bslots)])
# include 0x7eb84c (CreateTeam) if absent
if 0x7eb84c not in vts: vts.append(0x7eb84c); vts.sort()
s5={}; s6={}; s0={}
print('%-42s %-8s %-8s %-8s %-8s %-8s'%('class','vt','slot0','slot5','slot6','slot1'))
for vt in vts:
    sl=[u32(vt+4*k) for k in range(9)]
    nm=rtti(vt) or '?'
    print('%-42s %08x %08x %08x %08x %08x'%(nm,vt,sl[0],sl[5],sl[6],sl[1]))
    s5[sl[5]]=s5.get(sl[5],0)+1; s6[sl[6]]=s6.get(sl[6],0)+1; s0[sl[0]]=s0.get(sl[0],0)+1
print('--- slot5 distribution'); [print(' ',hex(k),v) for k,v in sorted(s5.items())]
print('--- slot6 distribution'); [print(' ',hex(k),v) for k,v in sorted(s6.items())]
print('--- slot0 distribution (count only)',len(s0),'distinct; base-identical:',s0.get(bslots[0],0))
