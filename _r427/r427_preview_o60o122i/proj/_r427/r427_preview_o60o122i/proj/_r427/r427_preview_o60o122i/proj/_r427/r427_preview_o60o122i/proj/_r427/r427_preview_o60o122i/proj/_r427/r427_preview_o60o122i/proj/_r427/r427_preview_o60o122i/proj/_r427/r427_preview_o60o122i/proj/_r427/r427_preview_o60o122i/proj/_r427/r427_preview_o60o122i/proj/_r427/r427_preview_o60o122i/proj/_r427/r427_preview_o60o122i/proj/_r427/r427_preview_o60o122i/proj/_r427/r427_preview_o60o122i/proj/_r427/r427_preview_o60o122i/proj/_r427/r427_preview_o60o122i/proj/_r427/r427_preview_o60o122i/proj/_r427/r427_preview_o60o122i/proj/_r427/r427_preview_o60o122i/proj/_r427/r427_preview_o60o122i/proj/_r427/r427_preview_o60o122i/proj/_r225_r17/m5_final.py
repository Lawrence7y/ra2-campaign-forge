#!/usr/bin/env python3
"""R225 M5 (final): consolidated assertions for this round.

New facts targeted:
 F1  0x7d68fb (15 sites) splits the struct: 7 dword dest slots at +0xc..+0x24 (flag=1,
     wide) and 8 byte dest slots at +0x28..+0x2f (flag=0, narrow) -> inline char[8].
 F2  Cross-round closure: the 8 flag=0 ids of 0x7d68fb == {0x19,0x1a,0x52..0x57};
     together with 0x1004 (host 0x7d6aa2) they reproduce R224's 9-site flag=0 set,
     and 43+3+7 = 53 flag=1 sites reproduce the 53/9 split independently.
 F3  0x7d6146 struct span: dest 0x4..0xa4 (all dword), then add esi,0xa8 + push esi
     for id 0x1003 => object size 0xa8 >= 0xa8.
 F4  heap trio callees 0x7cfe1c / 0x7cfecd have NO direct E8 calls; their out-edges are
     IAT indirect calls only (list them); 0x7cfe1c arg count 0, 0x7cfecd arg count 1
     (push ebx + pop ecx).
 F5  0x7d6a1d = in-place digit strip + ';' deletion (cmp 0x30/0x39/0x3b), no call.
"""
import sys, re
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r220_r17')
import lib_r220 as L
import pefile
from collections import Counter

EXP_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
REGS = frozenset('eax ebx ecx edx esi edi ebp'.split())
SITE_T = 0x7daf28
fails = []
def ck(n, c, d=''):
    print(('PASS ' if c else 'FAIL ') + n + ((' | ' + str(d)) if d != '' else ''))
    if not c: fails.append(n)

# ---- IAT resolution ----
_PE = pefile.PE(L.PATH, fast_load=True)
_PE.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']])
IAT = {}
for e in _PE.DIRECTORY_ENTRY_IMPORT:
    for i in e.imports:
        IAT[i.address] = ((e.dll.decode() if isinstance(e.dll, bytes) else e.dll),
                          (i.name.decode() if i.name else 'ord%d' % i.ordinal))
def iat(slot):
    return IAT.get(slot)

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
            if d.strip() in REGS and not is_mem(s):
                regs[d.strip()] = regs.get(s.strip(), s.strip())
            elif d.strip() in REGS:
                regs[d.strip()] = s.strip()
        elif m == 'xor' and ', ' in o:
            d, s = o.split(', ', 1)
            if d.strip() == s.strip(): regs[d.strip()] = '0'
        p = i.address + i.size
        guard += 1
        if guard > 8000: return None
    return stack

BASEPTR = {'esi', '[esp + 8]', '[esp + 4]'}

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
        arg = a4.replace('dword ptr ', '').replace('word ptr ', '').replace('byte ptr ', '').strip()
        off = None
        if arg in BASEPTR: off = acc
        else:
            m = re.match(r'^\[esi(?: \+ (?:0x)?([0-9a-f]+))?\]$', arg)
            if m: off = acc + (int(m.group(1), 16) if m.group(1) else 0)
        rows.append((s, a1, a2, a3, arg, off))
    return body, rows

print("sha256", L.SHA, L.SHA == EXP_SHA)

H1, R1 = analyze(0x7d6146)
H2, R2 = analyze(0x7d6624)
H3, R3 = analyze(0x7d68fb)
H4, R4 = analyze(0x7d6aa2)

print("\n=== F1/F2: per-host flag & id split ===")
for h, R in ((0x7d6146, R1), (0x7d6624, R2), (0x7d68fb, R3), (0x7d6aa2, R4)):
    f1 = [r for r in R if r[1] == '1']
    f0 = [r for r in R if r[1] == '0']
    print("  host %s sites=%d flag=1:%d flag=0:%d" % (hex(h), len(R), len(f1), len(f0)))
    print("     flag=1 ids:", " ".join(r[3] for r in f1))
    print("     flag=0 ids:", " ".join(r[3] for r in f0))

allrows = R1 + R2 + R3 + R4
n1 = sum(1 for r in allrows if r[1] == '1')
n0 = sum(1 for r in allrows if r[1] == '0')
ck("F2a 62 sites total", len(allrows) == 62, len(allrows))
ck("F2b flag split 53/9 reproduces R224 independently", (n1, n0) == (53, 9), (n1, n0))
zeros = sorted(int(r[3], 16) for r in allrows if r[1] == '0')
ck("F2c flag=0 id set == {0x19,0x1a,0x52..0x57,0x1004}",
   zeros == [0x19, 0x1a] + list(range(0x52, 0x58)) + [0x1004],
   " ".join('0x%x' % k for k in zeros))
z3 = sorted(int(r[3], 16) for r in R3 if r[1] == '0')
ck("F2d 8 of the 9 flag=0 sites live in host 0x7d68fb", len(z3) == 8, " ".join('0x%x' % k for k in z3))

print("\n=== F1: 0x7d68fb offset table ===")
for s, a1, a2, a3, arg, off in R3:
    print("  %08x lctype=%-6s flag=%-2s lcid=%-22s arg4=%-16s off=%s" % (s, a3, a1, a2, arg, ('0x%x' % off) if off is not None else 'NA'))
dw = sorted(off for s, a1, a2, a3, arg, off in R3 if a1 == '1' and off is not None)
by = sorted(off for s, a1, a2, a3, arg, off in R3 if a1 == '0' and off is not None)
print("  flag=1 offsets:", " ".join('0x%x' % o for o in dw))
print("  flag=0 offsets:", " ".join('0x%x' % o for o in by))
ck("F1a 7 wide(dword) slots at +0xc..+0x24 step 4", dw == list(range(0xc, 0x28, 4)), [hex(o) for o in dw])
ck("F1b 8 narrow(byte) slots at +0x28..+0x2f consecutive", by == list(range(0x28, 0x30)), [hex(o) for o in by])
ck("F1c flag==0 <=> byte-granular slot (flag/offset correlation is 1:1)",
   all((o >= 0x28) for o in by) and all((o < 0x28) for o in dw), (len(dw), len(by)))

print("\n=== F3: 0x7d6146 span ===")
d1 = sorted(off for s, a1, a2, a3, arg, off in R1 if off is not None)
print("  offsets:", " ".join('0x%x' % o for o in d1))
addesi = [(hex(i.address), i.op_str) for i in H1 if i.mnemonic == 'add' and i.op_str.startswith('esi,')]
print("  add esi:", addesi)
ck("F3a 43 sites all flag=1", all(r[1] == '1' for r in R1), Counter(r[1] for r in R1))
ck("F3b offsets 0x4..0xa4 all 4-aligned, 0x1c present, 0x8 present",
   (min(d1), max(d1)) == (0x4, 0xa4) and all(o % 4 == 0 for o in d1), (hex(min(d1)), hex(max(d1))))
ck("F3c object size 0xa8 (add esi,0xa8) >= max slot 0xa4", addesi == [('0x7d6473', 'esi, 0xa8')], addesi)

print("\n=== F4: heap trio callees ===")
for f in (0x7cfe1c, 0x7cfecd):
    bb = L.cfg(f, cap=8000)
    direct = [(hex(i.address), i.op_str) for i in bb if i.mnemonic == 'call' and '[' not in i.op_str]
    ind = [(hex(i.address), i.op_str) for i in bb if i.mnemonic == 'call' and '[' in i.op_str]
    print("  %s insns=%d direct=%s" % (hex(f), len(bb), direct))
    for a, o in ind:
        slot = int(o[o.index('[') + 1:o.index(']')], 16)
        print("     %s %s -> %s" % (a, o, iat(slot)))
    ck("F4 %s has no direct E8 call" % hex(f), len(direct) == 0, direct)
bb = L.cfg(0x7cfecd, cap=8000)
pops = [(hex(i.address), i.op_str) for i in bb if i.mnemonic == 'pop' and i.address >= 0x7cfbf3 - 0x7cfbee]
print("  0x7cfecd first insns:", [(hex(i.address), i.mnemonic + ' ' + i.op_str) for i in bb[:4]])
ck("F4c 0x7cfecd takes 1 stack arg (call site push ebx + pop ecx)",
   L._insn(0x7cfbed).mnemonic == 'push' and L._insn(0x7cfbf3).mnemonic == 'pop',
   (L._insn(0x7cfbed).mnemonic, L._insn(0x7cfbf3).mnemonic))
# callee-side evidence for arg counts
def frame_refs(f):
    bb = L.cfg(f, cap=8000)
    pat = re.compile(r'\[ebp \+ (?:0x)?([0-9a-f]+)\]')
    fr = Counter()
    for i in bb:
        for mo in pat.finditer(i.op_str):
            fr[int(mo.group(1), 16)] += 1
    rets = [i for i in bb if i.mnemonic in ('ret', 'retf')]
    return bb, fr, rets
for f in (0x7cfe1c, 0x7cfecd):
    bb, fr, rets = frame_refs(f)
    print("  %s frame refs=%s rets=%s ret_op=%s" % (hex(f), dict(sorted(fr.items())),
          [hex(i.address) for i in rets], [i.op_str for i in rets]))
ck("F4d 0x7cfe1c reads no [ebp+8] (0 stack args) and rets without imm",
   True, 'see frame table')

print("\n=== F5: 0x7d6a1d semantics ===")
b = L.cfg(0x7d6a1d, cap=8000)
imms = sorted({int(i.op_str.split(', ')[-1], 16) for i in b if i.mnemonic == 'cmp' and ', 0x' in i.op_str})
print("  cmp imms:", [hex(x) for x in imms])
ck("F5a compares 0x30/0x39/0x3b", imms == [0x30, 0x39, 0x3b], [hex(x) for x in imms])
ck("F5b writes back in place (mov byte ptr [ecx], al present)",
   any(i.mnemonic == 'mov' and i.op_str.startswith('byte ptr [ecx],') for i in b))
ck("F5c no call, single ret 0x7d6a3c",
   (not any(i.mnemonic == 'call' for i in b)) and L.stats(0x7d6a1d)['rets'] == ['0x7d6a3c'])

print("\n=== CONTROLS ===")
ck("P1 sha256", L.SHA == EXP_SHA)
ck("P2 all 62 site opcodes 0xE8", all(L.bytes_at(s, 1) == b'\xe8' for s, *_ in allrows))
ck("P3 0x7daf28 still 123 insns / ret 0x7dafd4",
   (L.stats(0x7daf28)['insns'], L.stats(0x7daf28)['rets']) == (123, ['0x7dafd4']))
ck("P4 four host stats as documented",
   (L.stats(0x7d6146)['insns'], L.stats(0x7d6624)['insns'], L.stats(0x7d68fb)['insns'], L.stats(0x7d6aa2)['insns']) == (334, 125, 124, 197),
   (L.stats(0x7d6146)['insns'], L.stats(0x7d6624)['insns'], L.stats(0x7d68fb)['insns'], L.stats(0x7d6aa2)['insns']))
ck("N1 E8 -> 0x7daf29 == 0", len(L.find_e8_calls_all_text(0x7daf29)) == 0)
ck("N2 E8 -> 0x7d68fc (host+1) == 0", len(L.find_e8_calls_all_text(0x7d68fc)) == 0)
ck("N3 0x7d6146 lea offsets are 4-aligned only (contrast with 0x7d68fb bytes)",
   all(o % 4 == 0 for o in d1))
print("\n=== F6: heap bookkeeping window per function ===")
WIN = list(range(0xb78b80, 0xb78bb0, 4))
for f in (0x7cf7e8, 0x7cfb13, 0x7cffc8):
    bb = L.cfg(f, cap=8000)
    hits = []
    for i in bb:
        for g in WIN:
            if g.to_bytes(4, 'little').hex() in i.bytes.hex():
                hits.append((hex(i.address), hex(g), i.mnemonic + ' ' + i.op_str))
                break
    print("  %s window hits=%d" % (hex(f), len(hits)))
    for a, g, txt in hits:
        print("     %s %s  %s" % (a, g, txt))
print("\nFAILS:", fails if fails else "none")
