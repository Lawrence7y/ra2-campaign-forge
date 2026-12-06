import sys, re
sys.path.insert(0, "/home/t628/projects/ra2-campaign-forge/_r220_r17")
from lib_r220 import *
import lib_r220 as L

def pstats(name, entry, **kw):
    s = stats(entry, **kw)
    print(f"{name} {entry:#x}: insns={s['insns']} bytes={s['bytes']} ret={s.get('ret')}")
    print(f"   rets={s.get('rets')}")
    print(f"   first={s.get('first')}  last={s.get('last')}")
    return s

print("### C1 lib cfg 0x7d0a20")
ins = cfg(0x7d0a20)
print("  insns", len(ins), "span", ins[-1].address+ins[-1].size-0x7d0a20, "rets", sum(1 for i in ins if i.mnemonic.startswith('ret')))
print("  last:", hex(ins[-1].address), ins[-1].mnemonic, ins[-1].op_str, "bytes", bytes_at(ins[-1].address, ins[-1].size).hex())

print("### C2 full closure with jump tables")
JMPTAB_RE = re.compile(r"dword ptr \[(\w+)\*4 \+ (0x[0-9a-f]+)\]")
def full_cfg(entry, cap=30000):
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
                if m:
                    tab = int(m.group(2),16)
                    for k in range(256):
                        t = dword(tab + 4*k)
                        if t is None or not (TLO <= t < THI): break
                        stack.append(t)
                    break
                if i.op_str.startswith("0x"):
                    a = int(i.op_str,16); continue
                break
            if mn in JCC:
                if i.op_str.startswith("0x"): stack.append(int(i.op_str,16))
            a = i.address + i.size
    return [seen[k] for k in sorted(seen)]

fi = full_cfg(0x7d0a20)
rets = [i for i in fi if i.mnemonic in ("ret","retf")]
print("  insns", len(fi), "span", fi[-1].address+fi[-1].size-0x7d0a20, "rets", len(rets))
print("  ret addrs:", [hex(i.address) for i in rets])
print("  last:", hex(fi[-1].address), fi[-1].mnemonic, fi[-1].op_str)

print("### C4 each ret preceded within 5 insns by mov eax,[ebp+8]")
byaddr = {i.address: i for i in fi}
idx = {i.address: k for k, i in enumerate(fi)}
for r in rets:
    k = idx[r.address]
    win = fi[max(0,k-5):k]
    hit = [ (hex(w.address), w.mnemonic, w.op_str) for w in win if w.mnemonic=="mov" and w.op_str.startswith("eax, dword ptr [ebp + 8]") ]
    print(f"  ret {r.address:#x}: prev5={[(hex(w.address), w.mnemonic+' '+w.op_str) for w in win]} HIT={hit}")
