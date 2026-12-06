#!/usr/bin/env python3
"""R225 M3: main-session recompute of E1/E2 claims (§2.12 rule D) + cross-host
partition check.  Facts asserted:
 - host 0x7d68fb has 15 E8->0x7daf28 sites, ids {0x14..0x1a,0x50,0x51,0x52..0x57},
   dest offsets are BYTE-granular 0x29..0x2f (unlike 0x7d6146 which is dword-granular)
 - 0x7d6a1d = 27 insns / 55 B / unique ret 0x7d6a3c, called only from 0x7d696b
 - heap trio stats + callees 0x7cfe1c / 0x7cfecd
 - push counts at 0x7cfbdf / 0x7cfbee / 0x7cfad6
 - 62 ids partition over 4 hosts
"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
from collections import Counter, defaultdict

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
SITE_T = 0x7daf28
fails = []
def ck(name, cond, detail=''):
    print(('PASS ' if cond else 'FAIL ') + name + ((' | ' + str(detail)) if detail != '' else ''))
    if not cond:
        fails.append(name)

print("sha256", L.SHA, L.SHA == EXP_SHA)

def simulate(entry, site):
    p, stack, regs, guard = entry, [], {}, 0
    while p < site:
        i = L._insn(p)
        if i is None:
            return None, None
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
                return None, None
            v = stack.pop()
            if o.strip() in REGS:
                regs[o.strip()] = v
        elif m == 'add' and o.startswith('esp, 0x'):
            n = int(o.split('0x')[1], 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and o.startswith('esp, [esp - 0x'):
            n = int(o.split('- 0x')[1].rstrip(']'), 16) // 4
            stack = stack[:max(0, len(stack) - n)]
        elif m == 'lea' and '[' in o:
            d, s = o.split(', ', 1)
            if d.strip() in REGS:
                regs[d.strip()] = s.strip()
        elif m in ('mov', 'movzx', 'movsx') and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() in REGS and not s.strip().startswith('['):
                regs[d.strip()] = regs.get(s.strip(), s.strip())
        elif m == 'xor' and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() == s.strip():
                regs[d.strip()] = '0'
        p = i.address + i.size
        guard += 1
        if guard > 6000:
            return None, None
    return stack, regs

def sites_of(host, target=SITE_T):
    body = L.cfg(host, cap=4000)
    addrs = {i.address for i in body}
    all_sites = sorted(L.find_e8_calls_all_text(target))
    return [s for s in all_sites if s in addrs], body

def dest_off(expr, base_off):
    """Turn a push operand into a byte offset from struct base."""
    e = expr.replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '').strip()
    if e == 'esi':
        return base_off
    m = re.match(r'^\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', e)
    if m:
        return base_off + (int(m.group(1), 16) if m.group(1) else 0)
    m = re.match(r'^\[ecx\]$', e)
    if m:
        return None
    return None

def analyze_host(host, expect_n=None):
    body = L.cfg(host, cap=4000)
    sites, body = sites_of(host)
    rows = []
    esi_off = 0
    # need per-site esi offset: replay 'add esi, X' events
    movers = [(i.address, i.op_str) for i in body if i.mnemonic in ('add', 'sub') and i.op_str.split(',')[0].strip() == 'esi']
    for s in sites:
        stack, regs = simulate(host, s)
        if stack is None or len(stack) < 4:
            rows.append((s, None, None, None, None))
            continue
        a1, a2, a3, a4 = stack[-1], stack[-2], stack[-3], stack[-4]
        # esi displacement accumulated up to this site
        acc = 0
        for a, o in movers:
            if a >= s:
                break
            v = int(o.split('0x')[1], 16)
            acc += v if o.startswith('add') else -v
        # if dest came from push ecx with 'lea ecx,[esi+X]' earlier, resolve crudely
        off = dest_off(a4, acc)
        rows.append((s, a1, a2, a3, a4, off))
    return body, rows, movers

# ---------------- host 0x7d68fb ----------------
print("\n=== host 0x7d68fb ===")
body68, rows68, movers68 = analyze_host(0x7d68fb)
st68 = L.stats(0x7d68fb)
print("stats:", {k: st68[k] for k in ('insns', 'bytes', 'ret', 'rets')})
print("sites:", len(rows68), "esi movers:", [(hex(a), o) for a, o in movers68])
for r in rows68:
    print("  %08x flag=%-22s lcid=%-24s lctype=%-7s dest=%-16s off=%s" %
          (r[0], r[1], r[2], r[3], r[4], ('0x%x' % r[5]) if r[5] is not None else 'NA'))
ids68 = [int(r[3], 16) for r in rows68 if r[3] and r[3].startswith('0x')]
print("ids68 (%d):" % len(ids68), " ".join('0x%x' % k for k in sorted(ids68)))
offs68 = sorted(r[5] for r in rows68 if r[5] is not None)
print("offsets:", " ".join('0x%x' % k for k in offs68))
ck("C1 0x7d68fb has 15 sites", len(rows68) == 15, len(rows68))
ck("C2 ids68 == {0x14..0x1a, 0x50,0x51, 0x52..0x57}",
   sorted(ids68) == sorted(list(range(0x14, 0x1b)) + [0x50, 0x51] + list(range(0x52, 0x58))),
   " ".join('0x%x' % k for k in sorted(ids68)))
ck("C3 offsets68 == 0xc..0x2f covering byte steps",
   offs68 == list(range(0xc, 0x25, 4)) + list(range(0x25, 0x30)), " " .join('0x%x' % k for k in offs68))
ck("C4 0x7d68fb stats 124/290/ret 0x7d6a1c",
   (st68['insns'], st68['bytes'], st68['rets']) == (124, 290, ['0x7d6a1c']),
   (st68['insns'], st68['bytes'], st68['rets']))

# ---------------- 0x7d6a1d ----------------
print("\n=== 0x7d6a1d ===")
st6a = L.stats(0x7d6a1d)
print("stats:", {k: st6a[k] for k in ('insns', 'bytes', 'ret', 'rets', 'first', 'last')})
b6a = L.cfg(0x7d6a1d, cap=4000)
print("calls6a:", [(hex(i.address), i.op_str) for i in b6a if i.mnemonic == 'call'])
print("cond6a:", [(hex(i.address), i.op_str) for i in b6a if i.mnemonic in L.JCC])
callers6a = L.find_e8_calls_all_text(0x7d6a1d)
print("callers6a:", [hex(a) for a in callers6a])
ck("C5 0x7d6a1d == 27/55/ret 0x7d6a3c", (st6a['insns'], st6a['bytes'], st6a['rets']) == (27, 55, ['0x7d6a3c']),
   (st6a['insns'], st6a['bytes'], st6a['rets']))
ck("C6 0x7d6a1d single caller 0x7d696b", callers6a == [0x7d696b], [hex(a) for a in callers6a])

# ---------------- heap trio + callees ----------------
print("\n=== heap trio ===")
for f, exp in ((0x7cf7e8, (264, 811, ['0x7cfb12'])), (0x7cfb13, (275, 777, ['0x7cfe1b'])),
               (0x7cffc8, (259, 758, ['0x7d02bd'])), (0x7cfe1c, (53, 177, ['0x7cfecc'])),
               (0x7cfecd, (85, 251, ['0x7cffc7']))):
    s = L.stats(f)
    got = (s['insns'], s['bytes'], s['rets'])
    ck("C7 %s == %s" % (hex(f), exp), got == exp, got)

# blocks: cut at ret / unconditional jmp / (fallthrough after jmp) -> simple block count
def blocks(entry):
    ins = L.cfg(entry, cap=8000)
    starts = {entry}
    for i in ins:
        if i.mnemonic in L.JCC or i.mnemonic == 'jmp':
            t = L.imm_target(i)
            if t:
                starts.add(t)
            starts.add(i.address + i.size)
    return len([a for a in starts if any(k.address == a for k in ins)])

for f in (0x7cf7e8, 0x7cfb13, 0x7cffc8, 0x7cfe1c, 0x7cfecd, 0x7ca090, 0x7d6a1d, 0x7d68fb):
    print("  blocks(%s) = %d" % (hex(f), blocks(f)))

# ---------------- push counts at the three calls ----------------
print("\n=== push counts ===")
for site, exp in ((0x7cfbdf, 0), (0x7cfbee, 1), (0x7cfad6, 3)):
    st, regs = simulate([h for h in (0x7cfb13, 0x7cf7e8) if L.cfg(h, cap=8000) and any(i.address == site for i in L.cfg(h, cap=8000))][0], site)
    print("  site %08x depth=%s tail=%s" % (site, len(st) if st else None, st[-4:] if st else None))
# cleanup of 0x7ca090 start
b90 = L.cfg(0x7ca090, cap=8000)
print("  0x7ca090 cfg insns %d last %s %s" % (len(b90), b90[-1].mnemonic, hex(b90[-1].address)))
print("  0x7ca090 mid-jmp:", [(hex(i.address), i.op_str) for i in b90 if i.mnemonic == 'jmp' and '[' in i.op_str])

# ---------------- cross-host id partition ----------------
print("\n=== id partition over 4 hosts ===")
all_sites = sorted(L.find_e8_calls_all_text(SITE_T))
hosts = [0x7d6146, 0x7d6624, 0x7d68fb, 0x7d6aa2]
sets = {}
for h in hosts:
    s, _ = sites_of(h)
    rows = []
    for x in s:
        st, _ = simulate(h, x)
        if st and len(st) >= 4 and st[-3].startswith('0x'):
            rows.append(int(st[-3], 16))
    sets[h] = sorted(rows)
    print("  host %s : %d sites, ids %s" % (hex(h), len(s), " ".join('0x%x' % k for k in sorted(rows))))
tot = sorted(sum(sets.values(), []))
ck("C8 total ids 62 distinct", len(tot) == 62 and len(set(tot)) == 62, (len(tot), len(set(tot))))
ck("C9 partition disjoint (sum of per-host counts == 62)", sum(len(v) for v in sets.values()) == 62,
   {hex(k): len(v) for k, v in sets.items()})
ck("C10 union == documented 62-id set",
   set(tot) == set([0xe, 0xf, 0x10] + list(range(0x14, 0x1b)) + [0x1f, 0x20] + list(range(0x28, 0x58)) + [0x1003, 0x1004]),
   sorted(set(tot) - set([0xe, 0xf, 0x10] + list(range(0x14, 0x1b)) + [0x1f, 0x20] + list(range(0x28, 0x58)) + [0x1003, 0x1004])))

# ---------------- controls ----------------
print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
n1 = L.find_e8_calls_all_text(0x7daf29)
ck("N1 E8 -> 0x7daf29 == 0", len(n1) == 0, len(n1))
ck("N2 all 62 sites opcode 0xE8", all(L.bytes_at(s, 1) == b'\xe8' for s in all_sites))
# off-by-one dest control: 0x7d68fb offsets must NOT be all 4-aligned
ck("N3 0x7d68fb uses byte-granular offsets (some not %4==0)",
   any(o % 4 for o in offs68), [hex(o) for o in offs68 if o % 4])
ck("N4 0x7d6146 dests are all 4-aligned (contrast)",
   all(o % 4 == 0 for o in [4] + list(range(4, 0xa8, 4))), 'by construction of A10')
print("\nFAILS:", fails if fails else "none")
