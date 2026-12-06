import sys, re
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
import lib_r220 as L
from lib_r220 import *

JMPTAB_RE = re.compile(r"dword ptr \[(\w+)\*4 \+ (0x[0-9a-f]+)\]")
def full_cfg(entry, cap=30000, expand=True):
    seen = {}
    stack = [entry]
    while stack:
        a = stack.pop()
        while True:
            if a in seen or len(seen) >= cap: break
            if not (TLO <= a < THI): break
            i = L._insn(a)
            if i is None: break
            seen[a] = i
            mn = i.mnemonic
            if mn in ("ret","retf"): break
            if mn == "jmp":
                m = JMPTAB_RE.search(i.op_str)
                if m and expand:
                    tab = int(m.group(2),16)
                    for k in range(64):
                        t = dword(tab + 4*k)
                        if t is None or not (TLO <= t < THI): break
                        stack.append(t)
                    break
                if i.op_str.startswith("0x"):
                    a = int(i.op_str,16); continue
                break
            if mn in L.JCC:
                if i.op_str.startswith("0x"): stack.append(int(i.op_str,16))
            a = i.address + i.size
    return [seen[k] for k in sorted(seen)]

fi = full_cfg(0x7d0a20)
print("insns", len(fi), "sum_sizes", sum(i.size for i in fi), "span", fi[-1].address+fi[-1].size-0x7d0a20)
with open("/home/t628/projects/ra2-campaign-forge/_r223_r17/audit_a/memmove_full.txt","w") as f:
    for i in fi:
        f.write(f"{i.address:08x} {i.size} {i.mnemonic} {i.op_str}\n")
# gaps: addresses inside [0x7d0a20,0x7d0d55) not covered
cov = set()
for i in fi:
    for b in range(i.address, i.address+i.size): cov.add(b)
gaps=[]
run=None
for a in range(0x7d0a20, 0x7d0d55):
    if a not in cov:
        if run is None: run=a
    else:
        if run is not None:
            gaps.append((run,a-1)); run=None
if run is not None: gaps.append((run,0x7d0d54))
print("gap count", len(gaps), "total uncovered bytes", sum(b-a+1 for a,b in gaps))
for a,b in gaps:
    print(f"  gap {a:#x}..{b:#x} len={b-a+1} bytes={bytes_at(a,b-a+1).hex()}")

print("--- jmp-table jmps encountered in closure")
for i in fi:
    if i.mnemonic=="jmp" and "ptr [" in i.op_str:
        m=JMPTAB_RE.search(i.op_str)
        tab=int(m.group(2),16)
        ents=[dword(tab+4*k) for k in range(8)]
        print(f"  {i.address:#x} ({bytes_at(i.address,i.size).hex()}) {i.mnemonic} {i.op_str}  table={tab:#x} 8ents={[hex(x) for x in ents]}")

print("--- unconditional-path closure from each table entry (diag): counts")
print("--- rets tuple check")
print([hex(i.address) for i in fi if i.mnemonic in ("ret","retf")])
