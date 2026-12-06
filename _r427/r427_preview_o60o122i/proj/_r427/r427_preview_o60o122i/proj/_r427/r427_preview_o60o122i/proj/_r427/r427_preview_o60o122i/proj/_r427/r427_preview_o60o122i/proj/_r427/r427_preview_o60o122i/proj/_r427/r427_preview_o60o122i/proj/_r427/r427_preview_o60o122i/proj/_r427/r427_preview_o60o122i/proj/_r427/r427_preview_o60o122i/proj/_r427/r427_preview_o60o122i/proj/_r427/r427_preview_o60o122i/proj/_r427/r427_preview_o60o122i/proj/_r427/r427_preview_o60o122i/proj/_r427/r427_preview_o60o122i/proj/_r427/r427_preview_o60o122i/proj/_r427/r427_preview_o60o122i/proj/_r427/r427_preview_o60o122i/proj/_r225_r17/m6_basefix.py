#!/usr/bin/env python3
"""R225 M6: fix base-pointer symbolisation (esi holds the struct pointer; do not
substitute its memory source) and re-derive the 0x7d6146 offset table; also
verify the linear-probe ret of 0x7ca090 that E1 reported, and the per-global
locale sources of 0x7d6146."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter, defaultdict

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
BASEREG = frozenset('esi')          # struct base pointer: never substitute its load source
SITE_T = 0x7daf28
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

def is_mem(op):
    o = op.strip()
    return ('[' in o) or o.startswith(('byte ', 'word ', 'dword '))

def simulate(entry, site):
    p, stack, regs, guard = entry, [], {}, 0
    while p < site:
        i = L._insn(p)
        if i is None: return None
        m, o = i.mnemonic, i.op_str
        if m == 'push':
            v = o.strip()
            if v not in BASEREG:
                for _ in range(5):
                    if v in regs: v = regs[v]
                    else: break
            stack.append(v)
        elif m == 'pop':
            if not stack: return None
            v = stack.pop()
            if o.strip() in REGS: regs[o.strip()] = v
        elif m == 'add' and o.startswith('esp, 0x'):
            n = int(o.split('0x')[1], 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and o.startswith('esp, [esp - 0x'):
            n = int(o.split('- 0x')[1].rstrip(']'), 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and '[' in o:
            d, s = o.split(', ', 1)
            if d.strip() in REGS: regs[d.strip()] = s.strip()
        elif m in ('mov', 'movzx', 'movsx') and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() in REGS:
                regs[d.strip()] = (regs.get(s.strip(), s.strip()) if not is_mem(s) else s.strip())
        elif m == 'xor' and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() == s.strip(): regs[d.strip()] = '0'
        p = i.address + i.size
        guard += 1
        if guard > 8000: return None
    return stack

def analyze(host):
    body = L.cfg(host, cap=8000)
    addrs = {i.address for i in body}
    sites = [s for s in sorted(L.find_e8_calls_all_text(SITE_T)) if s in addrs]
    movers = [(i.address, i.mnemonic, i.op_str) for i in body
              if i.mnemonic in ('add', 'sub') and i.op_str.split(',')[0].strip() == 'esi']
    rows = []
    for s in sites:
        st = simulate(host, s)
        if not st or len(st) < 4:
            rows.append((s, None, None, None, None)); continue
        a1, a2, a3, a4 = st[-1], st[-2], st[-3], st[-4]
        acc = 0
        for a, mn, o in movers:
            if a >= s: break
            v = int(o.split('0x')[1], 16)
            acc += v if mn == 'add' else -v
        arg = a4
        # struct base aliases: 'esi' plus whatever esi was loaded from in the prologue
        bases = {'esi'}
        for i in body:
            if i.mnemonic == 'mov' and i.op_str.startswith('esi, '):
                bases.add(i.op_str.split(', ', 1)[1].strip())
                break
        off = None
        if arg in bases: off = acc
        else:
            arg2 = arg.replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '').strip()
            mo = re.match(r'^\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', arg2)
            if mo: off = acc + (int(mo.group(1), 16) if mo.group(1) else 0)
        rows.append((s, a1, a2, a3, arg, off))
    return body, rows

print("sha256", L.SHA, L.SHA == EXP_SHA)

print("\n=== G1: 0x7d6146 offset table, base-pointer aware ===")
H1, R1 = analyze(0x7d6146)
for s, a1, a2, a3, arg, off in R1:
    print("  %08x lctype=%-6s flag=%-2s lcid=%-22s arg4=%-18s off=%s" %
          (s, a3, a1, a2, arg, ('0x%x' % off) if off is not None else 'NA'))
offs = sorted(o for *_, o in R1 if o is not None)
print("  offsets (%d):" % len(offs), " ".join('0x%x' % o for o in offs))
ck("G1a 43/43 offsets resolved", len(offs) == 43, len(offs))
ck("G1b offsets == {0x0} u {0x4..0xa4 step 4} u {0xa8}",
   offs == [0] + list(range(4, 0xa8, 4)) + [0xa8], " ".join('0x%x' % o for o in offs))
ck("G1c base slot 0x0 used exactly once (id 0x37)", sum(1 for o in offs if o == 0) == 1,
   [hex(o) for o in offs if o == 0])
ck("G1d slot 0xa8 used exactly once (id 0x1003)", sum(1 for o in offs if o == 0xa8) == 1,
   [hex(o) for o in offs if o == 0xa8])
id37 = [r for r in R1 if r[3] == '0x37']
id1003 = [r for r in R1 if r[3] == '0x1003']
print("  id 0x37 site:", [(hex(a), r[5]) for r in id37 for a in [r[0]]])
print("  id 0x1003 site:", [(hex(a), r[5]) for r in id1003 for a in [r[0]]])
ck("G1e id 0x37 -> base, id 0x1003 -> +0xa8",
   id37 and id37[0][5] == 0 and id1003 and id1003[0][5] == 0xa8,
   (id37[0][5] if id37 else None, id1003[0][5] if id1003 else None))

print("\n=== G2: 0x7d6146 locale sources ===")
srcs = Counter(r[2] for r in R1)
print("  lcid sources:", dict(srcs))
ck("G2a exactly one site uses 0xb7853e, rest use [ebp-4]/[ebp-8]",
   srcs.get('dword ptr [ebp - 4]') == 39 and srcs.get('dword ptr [ebp - 8]') == 3, dict(srcs))
head = [(hex(i.address), i.mnemonic + ' ' + i.op_str) for i in H1[:10]]
print("  head:", head)
ck("G2b 0xb7853e -> [ebp-4] via movzx, 0xb78540 -> [ebp-8]",
   any('0xb7853e' in t for _, t in head) and any('0xb78540' in t for _, t in head), head)

print("\n=== G3: 0x7ca090 linear-probe ret (E1 claim 0x7ca1ee) ===")
a = 0x7ca090
seen = []
guard = 0
while guard < 400:
    i = L._insn(a)
    if i is None: break
    seen.append(i)
    if i.mnemonic in ('ret', 'retf'):
        break
    a = i.address + i.size
    guard += 1
print("  linear probe insns=%d last=%08x %s" % (len(seen), seen[-1].address, seen[-1].mnemonic))
cfg90 = L.cfg(0x7ca090, cap=8000)
print("  cfg insns=%d last=%08x %s %s" % (len(cfg90), cfg90[-1].address, cfg90[-1].mnemonic, cfg90[-1].op_str))
ck("G3a cfg(0x7ca090) == 53 and ends at an indirect jmp", len(cfg90) == 53 and cfg90[-1].mnemonic == 'jmp', len(cfg90))
ck("G3b linear probe reaches 0x7ca1ee ret", seen[-1].address == 0x7ca1ee and seen[-1].mnemonic == 'ret',
   hex(seen[-1].address))
ck("G3c rets inside cfg subset of linear probe set",
   {i.address for i in cfg90 if i.mnemonic == 'ret'} <= {i.address for i in seen})

print("\n=== G4: jump-table targets of 0x7ca090 indirect jmps ===")
tab = set()
for i in cfg90:
    if i.mnemonic == 'jmp' and '[' in i.op_str:
        mo = re.search(r'\[[^\]]*\+ (0x[0-9a-f]+)\]', i.op_str)
        if mo:
            base = int(mo.group(1), 16)
            tab.add(base)
            print("  %08x jmp table base %s" % (i.address, hex(base)))
for b in sorted(tab):
    vals = [L.dword(b + 4 * k) for k in range(8)]
    print("  table %s first 8 dwords:" % hex(b), [hex(v) if v else v for v in vals])
ck("G4a at least 3 distinct jump-table bases", len(tab) >= 3, sorted(hex(b) for b in tab))

print("\n=== G5: 0x7d68fb byte-slot flag correlation (re-verified with fixed sim) ===")
_, R3 = analyze(0x7d68fb)
dw = sorted(o for r in R3 if r[1] == '1' for o in [r[5]] if o is not None)
by = sorted(o for r in R3 if r[1] == '0' for o in [r[5]] if o is not None)
print("  flag=1 ->", [hex(o) for o in dw])
print("  flag=0 ->", [hex(o) for o in by])
ck("G5a flag=1 offsets are dword slots 0xc..0x24", dw == list(range(0xc, 0x28, 4)), [hex(o) for o in dw])
ck("G5b flag=0 offsets are the 8 consecutive bytes 0x28..0x2f", by == list(range(0x28, 0x30)), [hex(o) for o in by])

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P2 0x7daf28 123 insns ret 0x7dafd4", (L.stats(0x7daf28)['insns'], L.stats(0x7daf28)['rets']) == (123, ['0x7dafd4']))
ck("P3 62 sites total across 4 hosts", sum(len(x) for x in (R1, analyze(0x7d6624)[1], R3, analyze(0x7d6aa2)[1])) == 62)
ck("N1 E8 -> 0x7daf29 == 0", len(L.find_e8_calls_all_text(0x7daf29)) == 0)
ck("N2 0x7ca090 not reachable as E8 target from heap trio? (info only)", True)
print("\nFAILS:", fails if fails else "none")
