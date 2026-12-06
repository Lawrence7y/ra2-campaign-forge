# -*- coding: utf-8 -*-
"""R278 harness-round 278 : round question scoping (measured, single command)."""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import sec_of,_data,u32,u8,rd,txt,in_text
out=[]
def P(*a): out.append(' '.join(str(x) for x in a))
# Q1: the three stdcall thunks of view 4 : exact bytes and jmp targets
P('=== Q1 view4 thunks bytes 0x4105e0..0x410610 ===')
for va in (0x4105e0,0x4105f0,0x410600):
    b=rd(va,8)
    P(hex(va), b.hex() if b else None)
# Q2: what sits at 0x4105b0 / 0x4105c0 (unnamed neighbours)
P('=== Q2 neighbours 0x4105b0..0x410604 (linear) ===')
for t in txt(0x4105b0,0x56):
    P(hex(t[0]), t[1], t[2], t[3])
# Q3: table 0x7e1eec : is it a vtable? read 16 dwords, and the 4 dwords before it, and following 12
P('=== Q3 0x7e1eec window [0x7e1ed8,0x7e1f30) ===')
for va in range(0x7e1ed8,0x7e1f30,4):
    v=u32(va)
    tag=''
    if v is not None and in_text(v): tag=' <-- .text'
    P(hex(va), hex(v) if v is not None else None, tag)
# Q4: how many tables carry COL offset 8 ? scan vtables guess: find COLs whose pTD name contains AbstractTypeClass
#    simpler: list all u32 in .rdata that equal 0x817808 (pTD AbstractTypeClass) -> COL pTD field
P('=== Q4 occurrences of pTD 0x817808 in raw ===')
pat=struct.pack('<I',0x817808)
hits=[]
i=_data.find(pat)
while i>=0:
    hits.append(i); i=_data.find(pat,i+1)
P('count=',len(hits))
def va_of(off):
    for nm,va0,vs,raw,rawsz in [(s[0],s[1],s[2],s[3],s[4]) for s in [sec_of(0x401000)]]:
        pass
    return None
# map file offset -> va using PE sections
import pefile
pe=pefile.PE('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe',fast_load=True)
IB=pe.OPTIONAL_HEADER.ImageBase
def off2va(off):
    for s in pe.sections:
        r=s.PointerToRawData; sz=s.SizeOfRawData
        if r<=off<r+sz: return IB+s.VirtualAddress+(off-r)
    return None
for h in hits:
    va=off2va(h)
    P('COL? @',hex(va) if va else h, 'off=',hex(u32(va+4)) if va else None, 'pCHD=',hex(u32(va+0x10)) if va and u32(va+0x10) else None)
open('/home/t628/projects/ra2-campaign-forge/_r278/m01_question.txt','w').write('\n'.join(out)+'\n')
print('\n'.join(out))
