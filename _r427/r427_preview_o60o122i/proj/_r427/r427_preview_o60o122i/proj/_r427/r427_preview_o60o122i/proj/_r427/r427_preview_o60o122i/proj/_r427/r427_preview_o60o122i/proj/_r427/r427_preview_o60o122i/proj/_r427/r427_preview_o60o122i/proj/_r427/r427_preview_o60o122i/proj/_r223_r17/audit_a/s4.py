import sys, re
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
from lib_r220 import *

JMPTAB_RE = re.compile(r"dword ptr \[(\w+)\*4 \+ (0x[0-9a-f]+)\]")
def full_cfg(entry, cap=30000):
    seen = {}; stack=[entry]; tabs={}
    while stack:
        a = stack.pop()
        while True:
            if a in seen or len(seen) >= cap: break
            if not (TLO <= a < THI): break
            i = L._insn(a)
            if i is None: break
            seen[a]=i
            mn=i.mnemonic
            if mn in ("ret","retf"): break
            if mn=="jmp":
                m=JMPTAB_RE.search(i.op_str)
                if m:
                    tab=int(m.group(2),16); ents=[]
                    for k in range(8):
                        t=dword(tab+4*k)
                        if t is not None and TLO<=t<THI:
                            ents.append(t); stack.append(t)
                    tabs.setdefault(tab,set()).update(ents)
                    break
                if i.op_str.startswith("0x"):
                    a=int(i.op_str,16); continue
                break
            if mn in L.JCC:
                if i.op_str.startswith("0x"): stack.append(int(i.op_str,16))
            a=i.address+i.size
    return [seen[k] for k in sorted(seen)], tabs

fi,tabs = full_cfg(0x7d0a20)
rets=[i.address for i in fi if i.mnemonic in ("ret","retf")]
print("C2 insns",len(fi),"sum_sizes",sum(i.size for i in fi),"span",fi[-1].address+fi[-1].size-0x7d0a20,"rets",len(rets))
print("C2 ret addrs",[hex(x) for x in rets])
print("C2 tables used", {hex(k):sorted(hex(x) for x in v) for k,v in tabs.items()})
open("/home/t628/projects/ra2-campaign-forge/_r223_r17/audit_a/memmove_full.txt","w").write(
  "".join(f"{i.address:08x} {i.size} {i.mnemonic} {i.op_str}\n" for i in fi))

# C4
idx={i.address:k for k,i in enumerate(fi)}
print("C4:")
for r in rets:
    k=idx[r]; win=fi[max(0,k-5):k]
    print(f"  ret {r:#x} near={[(hex(w.address),w.mnemonic+' '+w.op_str) for w in win]}")

print("--- raw disasm 0x7d0a20..0x7d0a82")
a=0x7d0a20
while a<0x7d0a82:
    i=L._insn(a)
    if i is None: print(hex(a),"BAD"); break
    print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex():<20} {i.mnemonic} {i.op_str}")
    a=i.address+i.size
print("--- raw disasm 0x7d0bdb..0x7d0c14")
a=0x7d0bdb
while a<0x7d0c14:
    i=L._insn(a)
    if i is None: print(hex(a),"BAD"); break
    print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex():<20} {i.mnemonic} {i.op_str}")
    a=i.address+i.size
print("--- disasm 0x7d0b30..0x7d0b68")
a=0x7d0b30
while a<0x7d0b68:
    i=L._insn(a)
    if i is None: print(hex(a),"BAD"); break
    print(f"  {i.address:08x} {bytes_at(i.address,i.size).hex():<20} {i.mnemonic} {i.op_str}")
    a=i.address+i.size
