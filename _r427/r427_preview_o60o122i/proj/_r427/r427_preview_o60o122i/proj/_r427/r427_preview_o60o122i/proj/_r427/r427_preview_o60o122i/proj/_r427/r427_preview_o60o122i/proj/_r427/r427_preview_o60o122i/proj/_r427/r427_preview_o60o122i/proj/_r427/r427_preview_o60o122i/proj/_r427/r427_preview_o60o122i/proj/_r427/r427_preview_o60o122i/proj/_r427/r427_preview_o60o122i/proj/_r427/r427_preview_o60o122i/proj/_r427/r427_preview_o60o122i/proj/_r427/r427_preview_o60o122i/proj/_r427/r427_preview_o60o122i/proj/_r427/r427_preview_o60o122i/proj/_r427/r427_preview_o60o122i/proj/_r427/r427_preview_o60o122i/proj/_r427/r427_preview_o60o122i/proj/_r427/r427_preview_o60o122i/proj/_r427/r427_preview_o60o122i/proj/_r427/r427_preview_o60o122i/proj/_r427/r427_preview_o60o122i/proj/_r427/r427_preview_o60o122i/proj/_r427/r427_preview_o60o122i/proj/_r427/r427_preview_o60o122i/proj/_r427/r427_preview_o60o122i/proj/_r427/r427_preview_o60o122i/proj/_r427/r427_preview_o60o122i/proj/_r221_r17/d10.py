import sys; sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from lib_r220 import *
import pefile
def dump(lo,hi,name):
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None: print(hex(a),'BAD'); return
        print(f"{name} {i.address:08x} {i.mnemonic:8s} {i.op_str}")
        a=i.address+i.size
print('== refs env slots (img-wide) ==')
def refs_img(val):
    needle=(val&0xffffffff).to_bytes(4,'little')
    out=[];k=L._DATA.find(needle)
    while k>=0:
        for nm,v,vs,raw,rsz in SECS:
            if raw<=k<raw+rsz: out.append(v+(k-raw));break
        k=L._DATA.find(needle,k+1)
    return out
for va in (0xb781e4,0xb781ec,0xb78bb4,0xb78840,0xb78a64,0xb782b0,0x87c590,0x87c79c,0x87ca64):
    r=refs_img(va); print(hex(va),'n=',len(r),[hex(x) for x in r][:16],'static',hex(dword(va) if dword(va) is not None else 0))
print('== containing function of 0x7dab6c ==')
dump(0x7dab00,0x7dab6c,'PRE')
print('== 0x7dab9f..0x7dabc0 ==')
dump(0x7dab9f,0x7dabc0,'POST')
