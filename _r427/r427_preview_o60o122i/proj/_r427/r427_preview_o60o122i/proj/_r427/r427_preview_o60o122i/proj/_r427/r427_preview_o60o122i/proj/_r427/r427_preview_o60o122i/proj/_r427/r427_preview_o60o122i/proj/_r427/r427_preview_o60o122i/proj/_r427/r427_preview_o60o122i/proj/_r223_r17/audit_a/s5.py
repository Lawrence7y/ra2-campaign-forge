import sys
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
from lib_r220 import *

def dis(lo,hi,label):
    print(f"--- disasm {label} {lo:#x}..{hi:#x}")
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None:
            print(f"  {a:08x} BAD {bytes_at(a,8).hex()}"); a+=1; continue
        print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex():<22} {i.mnemonic} {i.op_str}")
        a=i.address+i.size

def st(label,entry,**kw):
    s=stats(entry,**kw)
    print(f"{label} {entry:#x}: insns={s['insns']} span={s.get('bytes')} ret={s.get('ret')} rets={s.get('rets')} last={s.get('last')}")
    return s

print("=== C6/C9 backward-path region 0x7d0bb8..0x7d0be8")
dis(0x7d0bb8,0x7d0be9,"backward")
print("=== C6 forward-aligned tail region 0x7d0b60..0x7d0bb8 (std/rep sites)")
dis(0x7d0b60,0x7d0bb8,"tails")
print("std/rep/cld scan 0x7d0a20..0x7d0d60:")
a=0x7d0a20
while a<0x7d0d60:
    i=L._insn(a)
    if i is None: a+=1; continue
    if i.mnemonic in ("std","cld","rep movsd","movsd"):
        print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex()} {i.mnemonic} {i.op_str}")
    a=i.address+i.size
print("byte-anchor fd/f3a5/fc occurrences in 0x7d0a20..0x7d0d60:")
blob=bytes_at(0x7d0a20,0x340)
for pat,name in ((b"\xfd","fd"),(b"\xf3\xa5","f3a5"),(b"\xfc","fc")):
    k=blob.find(pat)
    locs=[]
    while k>=0:
        locs.append(hex(0x7d0a20+k)); k=blob.find(pat,k+1)
    print(f"  {name}: {locs}")
