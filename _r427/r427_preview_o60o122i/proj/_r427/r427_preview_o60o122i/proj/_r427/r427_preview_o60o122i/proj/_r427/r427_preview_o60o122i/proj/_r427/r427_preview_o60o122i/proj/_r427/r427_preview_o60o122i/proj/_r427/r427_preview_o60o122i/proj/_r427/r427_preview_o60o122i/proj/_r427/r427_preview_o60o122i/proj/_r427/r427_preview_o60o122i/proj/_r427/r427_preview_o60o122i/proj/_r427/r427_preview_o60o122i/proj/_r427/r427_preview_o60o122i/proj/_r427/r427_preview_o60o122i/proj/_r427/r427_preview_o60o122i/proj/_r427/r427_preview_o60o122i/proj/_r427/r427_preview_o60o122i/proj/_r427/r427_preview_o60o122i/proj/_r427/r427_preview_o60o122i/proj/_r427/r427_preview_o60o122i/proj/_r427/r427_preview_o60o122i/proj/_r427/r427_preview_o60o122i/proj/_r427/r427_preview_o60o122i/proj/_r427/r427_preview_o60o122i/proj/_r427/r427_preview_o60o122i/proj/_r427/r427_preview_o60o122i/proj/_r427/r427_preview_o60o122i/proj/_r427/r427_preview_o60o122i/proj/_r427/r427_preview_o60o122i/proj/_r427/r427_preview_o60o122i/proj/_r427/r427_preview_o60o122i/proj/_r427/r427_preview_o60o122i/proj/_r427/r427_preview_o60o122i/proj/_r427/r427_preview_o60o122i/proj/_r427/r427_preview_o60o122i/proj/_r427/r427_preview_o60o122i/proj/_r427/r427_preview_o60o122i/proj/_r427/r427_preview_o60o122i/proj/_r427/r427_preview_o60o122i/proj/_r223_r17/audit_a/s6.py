import sys
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
from lib_r220 import *

def st(label,entry,**kw):
    s=stats(entry,**kw)
    print(f"[{label}] {entry:#x}: insns={s['insns']} span={s.get('bytes')} ret={s.get('ret')} rets={s.get('rets')} last={s.get('last')}")
    return s

def dis(lo,hi,label,show_ext=False):
    print(f"--- {label} {lo:#x}..{hi:#x}")
    a=lo
    while a<hi:
        i=L._insn(a)
        if i is None:
            print(f"  {a:08x} BAD {bytes_at(a,8).hex()}"); a+=1; continue
        ext=""
        if i.mnemonic in ("call","jmp") and "ptr [" in i.op_str:
            import re
            mm=re.search(r"ptr \[(0x[0-9a-f]+)\]", i.op_str)
            if mm:
                dv=dword(int(mm.group(1),16)); ext=f"  ; slot={mm.group(1)} -> {dv:#x}"
        print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex():<24} {i.mnemonic} {i.op_str}{ext}")
        a=i.address+i.size
    print()

for e in (0x7cd917,0x7cd93c,0x7cd960,0x7cd989,0x7d5ef8,0x7cbded,0x7cbe1c,0x7d461e):
    st("stat",e)
print()
dis(0x7cd917,0x7cd93c,"C11a 0x7cd917")
dis(0x7cd93c,0x7cd960,"C11b 0x7cd93c")
print("bytes 0x7cd917..0x7cd960:", bytes_at(0x7cd917,0x49).hex())
print("0x87c2a0 raw:", bytes_at(0x87c2a0,4).hex(), "= ", hex(dword(0x87c2a0)))
dis(0x7cd960,0x7cd989,"C13 0x7cd960")
dis(0x7cd989,0x7cd9f5,"C14 0x7cd989")
dis(0x7cbded,0x7cbe1c,"C17 0x7cbded")
dis(0x7cbe1c,0x7cbed2,"C18 0x7cbe1c")
dis(0x7d5ef8,0x7d5f40,"C15 0x7d5ef8")
dis(0x7d461e,0x7d4687,"C19/C20 0x7d461e")
