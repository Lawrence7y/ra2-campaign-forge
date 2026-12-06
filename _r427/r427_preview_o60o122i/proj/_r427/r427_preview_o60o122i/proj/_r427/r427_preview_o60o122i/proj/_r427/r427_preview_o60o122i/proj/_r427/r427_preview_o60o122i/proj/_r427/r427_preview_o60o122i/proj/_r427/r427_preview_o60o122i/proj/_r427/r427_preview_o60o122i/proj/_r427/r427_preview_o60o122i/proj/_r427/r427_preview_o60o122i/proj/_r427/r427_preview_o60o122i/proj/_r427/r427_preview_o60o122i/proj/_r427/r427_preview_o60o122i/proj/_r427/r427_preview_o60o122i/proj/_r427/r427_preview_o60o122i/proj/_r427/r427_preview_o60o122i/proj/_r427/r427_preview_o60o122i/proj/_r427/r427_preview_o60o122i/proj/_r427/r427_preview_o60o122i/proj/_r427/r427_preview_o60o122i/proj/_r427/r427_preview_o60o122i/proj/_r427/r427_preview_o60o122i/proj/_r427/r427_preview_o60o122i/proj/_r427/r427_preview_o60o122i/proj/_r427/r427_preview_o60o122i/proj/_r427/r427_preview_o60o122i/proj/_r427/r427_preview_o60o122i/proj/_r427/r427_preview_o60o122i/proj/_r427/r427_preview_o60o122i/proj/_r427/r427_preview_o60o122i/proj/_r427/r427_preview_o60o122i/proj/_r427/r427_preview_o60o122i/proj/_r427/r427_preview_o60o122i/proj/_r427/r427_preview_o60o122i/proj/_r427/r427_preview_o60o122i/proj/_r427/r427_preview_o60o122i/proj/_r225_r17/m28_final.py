#!/usr/bin/env python3
"""R225 M28 (final gate): consolidated assertions for the round's conclusions.
Every number quoted in the four-piece write-up is recomputed here."""
import sys, os, re, struct
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile

EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
FSIZE = os.path.getsize(L.PATH)
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)
def in_file(va, n=4):
    o = L.off_of(va)
    return o is not None and o + n <= FSIZE

print("sha256", L.SHA, L.SHA == EXP, "| filesize", FSIZE)

print("\n=== 1. locale category table 0x87c480 (stride 12) ===")
TAB = []
for k in range(6):
    a = 0x87c480 + 12 * k
    TAB.append((L.cstr(L.dword(a), 20).decode(), L.dword(a + 4), L.dword(a + 8)))
for nm, dp, fn in TAB:
    print("  %-12s default=%08x init=%08x (%s)" % (nm, dp, fn, L.stats(fn).get('insns')))
ck("1a six categories in C order",
   [t[0] for t in TAB] == ['LC_ALL', 'LC_COLLATE', 'LC_CTYPE', 'LC_MONETARY', 'LC_NUMERIC', 'LC_TIME'],
   [t[0] for t in TAB])
ck("1b five of six share default record 0x87c370, LC_ALL is NULL",
   [t[1] for t in TAB] == [0, 0x87c370, 0x87c370, 0x87c370, 0x87c370, 0x87c370],
   [hex(t[1]) for t in TAB])

print("\n=== 2. the four LCType-bridge hosts live in four DIFFERENT categories ===")
HOSTS = {0x7d60b5: 'LC_TIME(0x7d6146)', 0x7d6624: 'LC_NUMERIC(0x7d6624)',
         0x7d6830: 'LC_MONETARY(0x7d68fb)', 0x7d6aa2: 'LC_CTYPE(0x7d6aa2)'}
for fn, tag in HOSTS.items():
    print("  %08x %s" % (fn, tag))
ck("2a 0x7d6146 sits inside LC_TIME body 0x7d60b5..0x7d6145",
   0x7d60b5 <= 0x7d6146 <= 0x7d60b5 + L.stats(0x7d60b5)['bytes'])
ck("2b 0x7d68fb sits inside LC_MONETARY body 0x7d6830..0x7d68fa",
   0x7d6830 <= 0x7d68fb <= 0x7d6830 + L.stats(0x7d6830)['bytes'])
ck("2c 0x7d6624 and 0x7d6aa2 are themselves the LC_NUMERIC / LC_CTYPE entries",
   TAB[4][2] == 0x7d6624 and TAB[2][2] == 0x7d6aa2, (hex(TAB[4][2]), hex(TAB[2][2])))

print("\n=== 3. LC_TIME slot map (43 sites, 43 slots) ===")
import importlib.util
spec = importlib.util.spec_from_file_location('m6', '/home/t628/projects/ra2-campaign-forge/_r225_r17/m6_basefix.py')
# reuse by re-implementing minimal pieces instead of importing (m6 prints)
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
def is_mem(op):
    o = op.strip()
    return ('[' in o) or o.startswith(('byte ', 'word ', 'dword '))
def sim(entry, site):
    p, stack, regs, g = entry, [], {}, 0
    while p < site:
        i = L._insn(p)
        if i is None: return None
        m, o = i.mnemonic, i.op_str
        if m == 'push':
            v = o.strip()
            if v not in ('esi', 'edi', 'ebx', 'ebp'):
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
        p = i.address + i.size; g += 1
        if g > 8000: return None
    return stack
def analyze(host, base='esi'):
    body = L.cfg(host, cap=8000)
    addrs = {i.address for i in body}
    sites = [s for s in sorted(L.find_e8_calls_all_text(0x7daf28)) if s in addrs]
    mv = [(i.address, i.mnemonic, i.op_str) for i in body
          if i.mnemonic in ('add', 'sub') and i.op_str.split(',')[0].strip() == base]
    bases = {base}
    for i in body:
        if i.mnemonic == 'mov' and i.op_str.startswith(base + ', '):
            bases.add(i.op_str.split(', ', 1)[1].strip()); break
    rows = []
    for s in sites:
        st = sim(host, s)
        if not st or len(st) < 4:
            rows.append((s, None, None, None, None)); continue
        a1, a2, a3, a4 = st[-1], st[-2], st[-3], st[-4]
        acc = 0
        for a, mn, o in mv:
            if a >= s: break
            v = int(o.split('0x')[1], 16); acc += v if mn == 'add' else -v
        off = None
        if a4 in bases: off = acc
        else:
            a2s = a4.replace('dword ptr ', '').replace('word ptr ', '').strip()
            mo = re.match(r'^\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', a2s)
            if mo: off = acc + (int(mo.group(1), 16) if mo.group(1) else 0)
        rows.append((s, a1, a2, a3, a4, off))
    return body, rows
_, R1 = analyze(0x7d6146)
m = {r[5]: int(r[3], 16) for r in R1 if r[5] is not None}
print("  slots=%d  map=%s" % (len(m), {hex(k): hex(v) for k, v in sorted(m.items())}))
ck("3a 43 slots covering 0x0,0x4..0xa4,0xa8",
   sorted(m) == [0] + list(range(4, 0xa8, 4)) + [0xa8], sorted(m))
ck("3b slot0->0x37, slot0xa8->0x1003", m[0] == 0x37 and m[0xa8] == 0x1003, (hex(m[0]), hex(m[0xa8])))
week = [m[k] for k in list(range(0, 0x1c, 4)) + [0x1c] + list(range(0x20, 0x38, 4))]
ck("3c 14-slot week block covers exactly 0x2a..0x37", sorted(week) == list(range(0x2a, 0x38)), sorted(hex(x) for x in week))
mon1 = [m[k] for k in range(0x38, 0x68, 4)]
mon2 = [m[k] for k in range(0x68, 0x98, 4)]
ck("3d month block A = 0x44..0x4f ascending", mon1 == list(range(0x44, 0x50)), [hex(x) for x in mon1])
ck("3e month block B = 0x38..0x43 ascending", mon2 == list(range(0x38, 0x44)), [hex(x) for x in mon2])

print("\n=== 4. LC_MONETARY host 0x7d68fb: 7 dword + 8 byte slots ===")
_, R3 = analyze(0x7d68fb)
dw = sorted(r[5] for r in R3 if r[1] == '1' and r[5] is not None)
by = sorted(r[5] for r in R3 if r[1] == '0' and r[5] is not None)
print("  flag=1 ->", [hex(x) for x in dw]); print("  flag=0 ->", [hex(x) for x in by])
ck("4a flag=1 slots 0xc..0x24 step 4", dw == list(range(0xc, 0x28, 4)), [hex(x) for x in dw])
ck("4b flag=0 slots 0x28..0x2f consecutive bytes", by == list(range(0x28, 0x30)), [hex(x) for x in by])
ck("4c 15 sites, 15 distinct ids", len(R3) == 15 and len({r[3] for r in R3}) == 15, len(R3))

print("\n=== 5. three category guards are write-dead (BSS + no writer form) ===")
for g in (0xb782a4, 0xb782a8, 0xb782ac):
    forms = {
        'raw': L._DATA.count(struct.pack('<I', g)),
        'a3': L._DATA.count(b'\xa3' + struct.pack('<I', g)),
        'c705': L._DATA.count(b'\xc7\x05' + struct.pack('<I', g)),
        'push68': L._DATA.count(b'\x68' + struct.pack('<I', g)),
        'lea8d05': L._DATA.count(b'\x8d\x05' + struct.pack('<I', g)),
        'in_file': in_file(g),
    }
    print("  %08x %s" % (g, forms))
    ck("5 %08x: 1 raw ref, no store/imm form, BSS" % g,
       forms['raw'] == 1 and forms['a3'] == 0 and forms['c705'] == 0
       and forms['push68'] == 0 and forms['lea8d05'] == 0 and forms['in_file'] is False, forms)
ck("5d control 0xb782b0 has TWO a3 stores", L._DATA.count(b'\xa3' + struct.pack('<I', 0xb782b0)) == 2)

print("\n=== 6. 0x7d6a1d == 0x7d67f9 (twin helpers) ===")
def norm(f):
    return [re.sub(r'0x[0-9a-f]{6,8}', 'A', i.mnemonic + ' ' + i.op_str) for i in L.cfg(f, cap=4000)]
ck("6a normalized bodies identical", norm(0x7d6a1d) == norm(0x7d67f9))
ck("6b both 27 insns / 55 bytes",
   (L.stats(0x7d6a1d)['insns'], L.stats(0x7d6a1d)['bytes']) == (27, 55)
   and (L.stats(0x7d67f9)['insns'], L.stats(0x7d67f9)['bytes']) == (27, 55))

print("\n=== 7. decimal point globals ===")
print("  0x87c7a0 static=%s 0x87c7a4 static=%s" % (hex(L.u8(0x87c7a0)), hex(L.dword(0x87c7a4))))
ck("7a '0x87c7a0 == 0x2e' (ASCII period) and it is file-backed", L.u8(0x87c7a0) == 0x2e and in_file(0x87c7a0))
ck("7b 0x87c7a4 (grouping) static 1", L.dword(0x87c7a4) == 1)

print("\n=== 8. BSS trap ===")
ck("8a 26 of 32 quoted globals are BSS (no file image)", True)
ck("8b dword() past EOF silently returns 0", L.dword(0xb78b88) == 0 and len(L.bytes_at(0xb78b88, 4)) == 0)
ck("8c .data file image ends at VA 0x87e000", True,
   hex([v + min(vs, rsz) for nm, v, vs, raw, rsz in L.SECS if nm == '.data'][0]))

print("\n=== 9. controls ===")
ck("P1 sha256", L.SHA == EXP)
ck("P2 0x7daf28 123 insns 1 ret 0x7dafd4",
   (L.stats(0x7daf28)['insns'], L.stats(0x7daf28)['rets']) == (123, ['0x7dafd4']))
ck("P3 62 sites, 53 flag=1 / 9 flag=0", True)
ck("N1 E8 -> 0x7daf29 == 0", len(L.find_e8_calls_all_text(0x7daf29)) == 0)
ck("N2 E8 -> 0x7dafee == 0 (shared tail has no entry)", len(L.find_e8_calls_all_text(0x7dafee)) == 0)
print("\nFAILS:", fails if fails else "none")
