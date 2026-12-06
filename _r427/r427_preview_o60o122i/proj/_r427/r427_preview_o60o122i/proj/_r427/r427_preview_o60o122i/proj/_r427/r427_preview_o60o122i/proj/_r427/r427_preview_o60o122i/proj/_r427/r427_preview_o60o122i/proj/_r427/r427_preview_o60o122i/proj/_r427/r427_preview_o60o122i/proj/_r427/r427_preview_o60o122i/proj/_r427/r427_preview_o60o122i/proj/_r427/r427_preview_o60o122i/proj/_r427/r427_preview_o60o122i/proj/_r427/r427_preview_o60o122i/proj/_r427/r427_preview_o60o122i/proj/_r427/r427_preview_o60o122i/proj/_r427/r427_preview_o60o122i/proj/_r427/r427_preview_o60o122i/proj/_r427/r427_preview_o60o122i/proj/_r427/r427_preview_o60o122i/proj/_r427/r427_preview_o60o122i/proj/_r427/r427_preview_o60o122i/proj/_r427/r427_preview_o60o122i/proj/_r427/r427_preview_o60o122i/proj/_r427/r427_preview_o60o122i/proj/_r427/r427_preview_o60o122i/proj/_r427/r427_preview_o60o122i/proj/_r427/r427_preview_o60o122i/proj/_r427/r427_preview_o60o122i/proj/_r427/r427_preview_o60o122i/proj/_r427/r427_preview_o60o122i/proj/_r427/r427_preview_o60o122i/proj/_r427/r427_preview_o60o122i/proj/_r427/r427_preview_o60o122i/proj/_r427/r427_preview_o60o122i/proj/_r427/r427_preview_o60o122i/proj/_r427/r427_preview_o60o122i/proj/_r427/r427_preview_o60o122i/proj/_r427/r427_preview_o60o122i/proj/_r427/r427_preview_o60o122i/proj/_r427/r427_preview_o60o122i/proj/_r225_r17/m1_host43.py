#!/usr/bin/env python3
"""R225 M1: host 0x7d6146 -- 43 LCType sites, per-site dest (lea -> esi offset),
full [esi+X] displacement census, struct boundary evidence. Self-contained; uses
only L._insn / L.cfg / L.find_e8_calls_all_text (no whole-.text detail disasm)."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter, defaultdict

SITE_T = 0x7daf28
HOST = 0x7d6146
EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

print("sha256", L.SHA, "== exp:", L.SHA == EXP_SHA)

sites = sorted(L.find_e8_calls_all_text(SITE_T))
print("A0 total E8 sites -> 0x7daf28 in .text:", len(sites))

st = L.stats(HOST)
print("A1 host stats:", {k: st[k] for k in ('entry', 'insns', 'bytes', 'ret', 'rets', 'first', 'last')})

body = L.cfg(HOST, cap=4000)
print("A2 host cfg insn count:", len(body), "last:", hex(body[-1].address), body[-1].mnemonic)
ins_by_addr = {i.address: i for i in body}

host_sites = [s for s in sites if s in ins_by_addr]
print("A3 sites inside host cfg:", len(host_sites))

# ---------- stack simulation with symbolic values ----------
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
MEM_RE = re.compile(r'(?:dword ptr |word ptr |byte ptr )?\[([^\]]+)\]')


def canon(op):
    return op.strip()


def simulate(site):
    """Walk host from entry to site, track a symbolic stack. Returns list of
    (label) for the 4 args in push order plus the depth at the site."""
    p = HOST
    stack = []          # list of symbolic strings, index 0 == deepest tracked
    regs = {}           # symbolic register map (only used for lea / mov reg,imm)
    guard = 0
    while p < site:
        i = L._insn(p)
        if i is None:
            return None, None, None
        m, o = i.mnemonic, i.op_str
        if m == 'push':
            v = o.strip()
            for _ in range(4):
                if v in regs:
                    v = regs[v]
                else:
                    break
            stack.append(v)
        elif m == 'pop':
            if not stack:
                return None, None, None
            v = stack.pop()
            if o.strip() in REGS:
                regs[o.strip()] = v
        elif m == 'add' and o.startswith('esp, 0x'):
            n = int(o.split('0x')[1], 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'sub' and o.startswith('esp, 0x'):
            pass
        elif m == 'lea' and o.startswith('esp, [esp - 0x'):
            n = int(o.split('- 0x')[1].rstrip(']'), 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and '[' in o:
            d, s2 = o.split(', ', 1)
            if d.strip() in REGS:
                regs[d.strip()] = s2.strip()
        elif m in ('mov', 'movzx', 'movsx') and ', ' in o:
            d, s2 = o.split(', ', 1)
            if d.strip() in REGS and not s2.strip().startswith('['):
                vv = s2.strip()
                regs[d.strip()] = regs.get(vv, vv)
        elif m == 'xor' and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() == s.strip():
                regs[d.strip()] = '0'
        p = i.address + i.size
        guard += 1
        if guard > 6000:
            return None, None, None
    return stack, regs, guard


rows = []
for s in host_sites:
    stack, regs, g = simulate(s)
    if stack is None:
        print("  site %08x SIM-FAIL" % s); continue
    if len(stack) < 4:
        print("  site %08x depth<4 (%d)" % (s, len(stack))); continue
    # callee frame 0x7daf28: [ebp+8]=arg1 flag, +0xc=arg2 lcid, +0x10=arg3 LCType, +0x14=arg4 dest
    # after call, top of stack (last pushed) is arg1.
    a1, a2, a3, a4 = stack[-1], stack[-2], stack[-3], stack[-4]
    rows.append((s, a1, a2, a3, a4, len(stack)))

print("\nA4 per-site (site | arg1 flag | arg2 lcid | arg3 LCType | arg4 dest):")
for s, a1, a2, a3, a4, d in rows:
    print("  %08x flag=%-4s Locale=%-22s LCType=%-8s dest=%-24s depth=%d" % (s, a1, a2, a3, a4, d))

ids = []
for s, a1, a2, a3, a4, d in rows:
    if a3.startswith('0x'):
        ids.append(int(a3, 16))
print("\nA5 imm LCType ids (%d):" % len(ids), " ".join('0x%x' % k for k in sorted(ids)))
print("A6 distinct ids:", len(set(ids)), "site<->id bijection:", len(ids) == len(set(ids)) == len(host_sites))

esc = [k for k in ids if True]
print("A7 id range buckets:",
      "lo(<=0x20):", sorted(k for k in ids if k <= 0x20),
      "mid(0x21..0x60):", sorted(k for k in ids if 0x21 <= k <= 0x60),
      "hi(>=0x1000):", sorted(k for k in ids if k >= 0x1000))

# ---------- [esi + X] census inside host ----------
disp = Counter()
disp_detail = defaultdict(list)
pat = re.compile(r'\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]')
for i in body:
    for mo in pat.finditer(i.op_str):
        v = int(mo.group(1), 16) if mo.group(1) else 0
        disp[v] += 1
        disp_detail[v].append((i.address, i.mnemonic + ' ' + i.op_str))
print("\nA8 [esi+X] displacements in host (%d distinct):" % len(disp))
for v in sorted(disp):
    print("  +0x%-3x n=%d  first: %08x %s" % (v, disp[v], disp_detail[v][0][0], disp_detail[v][0][1]))

# dest side: which esi offsets are used as dest (lea eax,[esi+X] followed by push eax)
leas = defaultdict(list)
for i in body:
    if i.mnemonic == 'lea':
        mo = re.match(r'^(\w+), \[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', i.op_str)
        if mo:
            leas[int(mo.group(2), 16) if mo.group(2) else 0].append((i.address, mo.group(1)))
print("\nA9 lea reg,[esi+X] in host (%d distinct offsets):" % len(leas))
for v in sorted(leas):
    print("  +0x%-3x n=%d  %s" % (v, len(leas[v]), [hex(a) for a, _ in leas[v]][:6]))

dest_offs = sorted(leas)
print("\nA10 dest offsets:", " ".join('+0x%x' % v for v in dest_offs))
print("A11 dest offsets == full disp set subset?:", set(dest_offs) <= set(disp))
print("A12 max dest offset: 0x%x ; contiguous from min?: %s"
      % (max(dest_offs), [v for v in range(min(dest_offs), max(dest_offs) + 4, 4) if v not in dest_offs]))

# ---------- other structural facts ----------
cond = [i for i in body if i.mnemonic in L.JCC]
print("\nA13 cond jumps in host:", len(cond), "targets:",
      sorted(set(L.imm_target(i) for i in cond if L.imm_target(i))))
calls = [(i.address, L.imm_target(i)) for i in body if i.mnemonic == 'call']
print("A14 calls in host:", len(calls))
cc = Counter(t for _, t in calls)
for t, n in sorted(cc.items(), key=lambda kv: (-kv[1], kv[0] if kv[0] else 0)):
    print("   -> %s x%d" % (hex(t) if t else 'indirect', n))

# ---------- controls ----------
print("\n=== CONTROLS ===")
print("P1 sha256 match:", L.SHA == EXP_SHA)
print("P2 host ret list == [0x7d6493]:", st['rets'] == ['0x7d6493'], st['rets'])
print("P3 every host site opcode == 0xE8:", all(L.bytes_at(s, 1) == b'\xe8' for s in host_sites))
print("P4 site count at host == 43:", len(host_sites) == 43, len(host_sites))
n1 = L.find_e8_calls_all_text(0x7daf29)
print("N1 E8 -> 0x7daf29 == 0:", len(n1) == 0, len(n1))
print("N2 lea offsets all 4-aligned:", all(v % 4 == 0 for v in leas))
print("N3 no dest offset beyond 0x100:", max(dest_offs) < 0x100, hex(max(dest_offs)))
print("N4 stack depth constant across sites:", sorted(set(d for *_, d in rows)))
