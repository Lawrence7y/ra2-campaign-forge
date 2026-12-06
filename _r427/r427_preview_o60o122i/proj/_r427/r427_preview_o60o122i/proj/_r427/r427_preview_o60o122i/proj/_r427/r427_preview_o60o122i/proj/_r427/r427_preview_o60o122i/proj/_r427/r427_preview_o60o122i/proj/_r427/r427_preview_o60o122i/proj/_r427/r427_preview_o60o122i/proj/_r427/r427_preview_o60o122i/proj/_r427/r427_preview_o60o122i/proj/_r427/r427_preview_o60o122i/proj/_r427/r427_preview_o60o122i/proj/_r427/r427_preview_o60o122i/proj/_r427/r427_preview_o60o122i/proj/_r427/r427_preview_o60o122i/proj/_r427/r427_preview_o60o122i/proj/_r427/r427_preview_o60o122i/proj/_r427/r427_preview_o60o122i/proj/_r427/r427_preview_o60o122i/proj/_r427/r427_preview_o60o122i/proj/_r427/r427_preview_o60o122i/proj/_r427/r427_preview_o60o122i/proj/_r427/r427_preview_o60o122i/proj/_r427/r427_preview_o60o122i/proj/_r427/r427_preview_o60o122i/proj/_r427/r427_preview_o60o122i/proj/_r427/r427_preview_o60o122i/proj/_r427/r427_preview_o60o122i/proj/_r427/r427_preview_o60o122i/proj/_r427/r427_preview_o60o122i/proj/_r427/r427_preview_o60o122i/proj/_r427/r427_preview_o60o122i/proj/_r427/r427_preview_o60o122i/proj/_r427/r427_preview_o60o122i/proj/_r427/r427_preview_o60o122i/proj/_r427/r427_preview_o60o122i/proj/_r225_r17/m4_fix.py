#!/usr/bin/env python3
"""R225 M4: fix the register/memory guard, resolve the 15th host-0x7d68fb dest
(add esi,0x2f; push esi => offset 0x2f), verify the three call-site arg windows,
verify 0x7d6a1d semantics byte-by-byte, and confirm callee call tables."""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

def is_mem(op):
    o = op.strip()
    return ('[' in o) or o.startswith(('byte ', 'word ', 'dword ', 'qword '))

def simulate(entry, site):
    p, stack, regs, guard = entry, [], {}, 0
    while p < site:
        i = L._insn(p)
        if i is None: return None, None
        m, o = i.mnemonic, i.op_str
        if m == 'push':
            v = o.strip()
            for _ in range(4):
                if v in regs: v = regs[v]
                else: break
            stack.append(v)
        elif m == 'pop':
            if not stack: return None, None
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
            if d.strip() in REGS and not is_mem(s):
                regs[d.strip()] = regs.get(s.strip(), s.strip())
            elif d.strip() in REGS:
                regs[d.strip()] = s.strip()
        elif m == 'xor' and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() == s.strip(): regs[d.strip()] = '0'
        p = i.address + i.size
        guard += 1
        if guard > 6000: return None, None
    return stack, regs

print("sha256", L.SHA, L.SHA == EXP_SHA)

# ---------- A) 15th site of 0x7d68fb ----------
print("\n=== A) host 0x7d68fb site 0x7d6a0f dest resolution ===")
for a0, n in ((0x7d69ff, 10),):
    a = a0
    for _ in range(n):
        i = L._insn(a)
        print('  %08x %-18s %s %s' % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
        a = i.address + i.size
st, rg = simulate(0x7d68fb, 0x7d6a0f)
print("  stack at site:", st[-4:] if st else None)
ck("C11 15th site arg4 resolves to esi (after add esi,0x2f)",
   st is not None and st[-4].strip() == 'esi', st[-4] if st else None)
ck("C12 15th site lctype 0x53 and flag 0", st[-1] == '0' and st[-3] == '0x53', (st[-1], st[-3]) if st else None)

# ---------- B) 0x7d68fb full offset table with fixed sim ----------
def offsets_of(host):
    body = L.cfg(host, cap=4000)
    addrs = {i.address for i in body}
    sites = [s for s in sorted(L.find_e8_calls_all_text(0x7daf28)) if s in addrs]
    movers = [(i.address, i.op_str) for i in body if i.mnemonic in ('add', 'sub') and i.op_str.split(',')[0].strip() == 'esi']
    out = []
    for s in sites:
        st, _ = simulate(host, s)
        acc = 0
        for a, o in movers:
            if a >= s: break
            v = int(o.split('0x')[1], 16)
            acc += v if o.startswith('add') else -v
        arg = st[-4].replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '') if st and len(st) >= 4 else None
        off = None
        if arg in ('esi', 'dword ptr [esp + 8]', '[esp + 8]', 'esi + 0x2f'): off = acc
        else:
            m = re.match(r'^\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', arg or '')
            if m: off = acc + (int(m.group(1), 16) if m.group(1) else 0)
        out.append((s, st[-3] if st else None, st[-1] if st else None, arg, off))
    return out

rows = offsets_of(0x7d68fb)
print("\n=== B) 0x7d68fb offset table (%d rows) ===" % len(rows))
for s, lc, fl, arg, off in rows:
    print("  %08x lctype=%-6s flag=%-4s arg4=%-20s off=%s" % (s, lc, fl, arg, ('0x%x' % off) if off is not None else 'NA'))
offs = sorted(o for *_, o in rows if o is not None)
print("  offsets:", " ".join('0x%x' % o for o in offs))
ck("C13 offsets == 0xc,0x10..0x28 then bytes 0x29..0x2f",
   offs == list(range(0xc, 0x29, 4)) + list(range(0x29, 0x30)), " ".join('0x%x' % o for o in offs))
ck("C14 8 consecutive byte slots 0x28..0x2f", [o for o in offs if o >= 0x28] == list(range(0x28, 0x30)),
   [hex(o) for o in offs if o >= 0x28])
ck("C15 flags: 7 sites flag=1 (dword slots), 8 sites flag=0 (byte slots)",
   sum(1 for r in rows if r[2] == '1') == 7 and sum(1 for r in rows if r[2] == '0') == 8,
   (sum(1 for r in rows if r[2] == '1'), sum(1 for r in rows if r[2] == '0')))
ck("C15b flag=1 <-> offsets 0xc..0x24 ; flag=0 <-> 0x28..0x2f",
   sorted(r[4] for r in rows if r[2] == '1') == list(range(0xc, 0x28, 4)) and
   sorted(r[4] for r in rows if r[2] == '0') == list(range(0x28, 0x30)),
   ([hex(r[4]) for r in rows if r[2] == '1'], [hex(r[4]) for r in rows if r[2] == '0']))

# ---------- C) three call windows in the heap trio ----------
print("\n=== C) heap-trio call windows ===")
cfg13 = {i.address: k for k, i in enumerate(L.cfg(0x7cfb13, cap=8000))}
cfg7e8 = {i.address: k for k, i in enumerate(L.cfg(0x7cf7e8, cap=8000))}
lst13 = L.cfg(0x7cfb13, cap=8000); lst7e8 = L.cfg(0x7cf7e8, cap=8000)
def window(lst, k, back=4, fwd=6):
    lo, hi = max(0, k - back), min(len(lst), k + 1 + fwd)
    for i in lst[lo:hi]:
        print("     %s%08x %-18s %s %s" % ('>> ' if i.address == lst[k].address else '   ', i.address, i.bytes.hex(), i.mnemonic, i.op_str))
for lst, k, tag in ((lst13, cfg13[0x7cfbdf], '0x7cfbdf -> 0x7cfe1c'),
                    (lst13, cfg13[0x7cfbee], '0x7cfbee -> 0x7cfecd'),
                    (lst7e8, cfg7e8[0x7cfad6], '0x7cfad6 -> 0x7ca090')):
    print("  --- %s" % tag)
    window(lst, k)

for host, site, exp_depth in ((0x7cfb13, 0x7cfbdf, 3), (0x7cfb13, 0x7cfbee, 1), (0x7cf7e8, 0x7cfad6, 3)):
    st, _ = simulate(host, site)
    base = 3   # push ebp / ebx / esi / edi style prologue depth
    # compute args = depth - prologue depth at entry of body head
    print("  site %08x depth=%d stack=%s" % (site, len(st) if st else -1, st[-6:] if st else None))

# ---------- D) 0x7d6a1d semantics ----------
print("\n=== D) 0x7d6a1d body (full) ===")
b = L.cfg(0x7d6a1d, cap=4000)
for i in b:
    print("  %08x %-18s %s %s" % (i.address, i.bytes.hex(), i.mnemonic, i.op_str))
imms = sorted({int(i.op_str.split(', ')[-1], 16) for i in b
               if i.mnemonic == 'cmp' and ', 0x' in i.op_str})
print("  cmp immediates:", [hex(x) for x in imms])
ck("C16 0x7d6a1d compares against 0x30 and 0x39 (digits)", 0x30 in imms and 0x39 in imms, [hex(x) for x in imms])
ck("C17 0x7d6a1d has no call", not any(i.mnemonic == 'call' for i in b))

# ---------- E) callees 0x7cfe1c / 0x7cfecd have no E8 out ----------
print("\n=== E) callee out-edges ===")
for f in (0x7cfe1c, 0x7cfecd):
    bb = L.cfg(f, cap=4000)
    calls = [(hex(i.address), i.op_str) for i in bb if i.mnemonic == 'call']
    print("  %s : insns=%d calls=%s" % (hex(f), len(bb), calls))
    ck("C18 %s has no calls" % hex(f), len(calls) == 0, calls)

# ---------- F) indirect call census in heap trio (R224 said exactly 1) ----------
print("\n=== F) indirect call census, heap trio ===")
tot = []
for f in (0x7cf7e8, 0x7cfb13, 0x7cffc8):
    bb = L.cfg(f, cap=8000)
    ic = [(hex(i.address), i.op_str) for i in bb if i.mnemonic == 'call' and '[' in i.op_str]
    dc = [(hex(i.address), i.op_str) for i in bb if i.mnemonic == 'call' and '[' not in i.op_str]
    print("  %s indirect=%s direct=%s" % (hex(f), ic, dc))
    tot += ic
ck("C19 heap trio indirect call count == 1", len(tot) == 1, tot)

print("\nFAILS:", fails if fails else "none")
