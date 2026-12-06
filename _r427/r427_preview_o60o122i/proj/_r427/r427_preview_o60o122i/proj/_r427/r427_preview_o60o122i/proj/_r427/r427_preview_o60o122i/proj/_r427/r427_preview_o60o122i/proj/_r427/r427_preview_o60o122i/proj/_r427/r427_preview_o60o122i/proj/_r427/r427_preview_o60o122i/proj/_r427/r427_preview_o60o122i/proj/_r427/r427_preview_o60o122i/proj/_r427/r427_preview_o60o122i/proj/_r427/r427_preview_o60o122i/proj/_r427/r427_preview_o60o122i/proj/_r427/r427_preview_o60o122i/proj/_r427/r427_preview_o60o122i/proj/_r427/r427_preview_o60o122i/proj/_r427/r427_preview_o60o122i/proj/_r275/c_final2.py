# c_final2.py -- A6 final numbers: objdump full-coverage stores filtered by RD-validated instruction starts,
# plus base-register pre-offset resolution for the remaining non-exact sites.
import struct, json, re, subprocess
from collections import defaultdict, Counter, deque
import capstone
from capstone import CS_ARCH_X86, CS_MODE_32

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]
TX_VA, TX_RAW, TX_LEN = 0x401000, 0x1000, 0x3df38d
TX_END = TX_VA + TX_LEN

def sec_of(va):
    for nm, base, vsz, raw, rsz in SECS:
        if base <= va < base + vsz:
            if va - base + 4 > rsz:
                return nm, None
            return nm, raw + (va - base)
    return None, None

def dw(va):
    nm, o = sec_of(va)
    if o is None or o + 4 > len(B):
        return None
    return struct.unpack_from('<I', B, o)[0]

C = json.load(open('_r275/c_census.json'))
COLS = [tuple(x) for x in C['COLS']]
COLSET = set(x[0] for x in COLS)
VTSET = set(C['VT'])
NAME = {x[0]: x[2] for x in COLS}
def off_of(vt):
    c = dw(vt - 4)
    return dw(c + 4) if c in COLSET else None

md = capstone.Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

# ---- RD validity map ----
import pefile
pe = pefile.PE(IMG, fast_load=True)
seeds = {pe.OPTIONAL_HEADER.ImageBase + pe.OPTIONAL_HEADER.AddressOfEntryPoint}
for i in range(TX_RAW, TX_RAW + TX_LEN - 5):
    if B[i] in (0xE8, 0xE9):
        rel = struct.unpack_from('<i', B, i + 1)[0]
        t = TX_VA + (i - TX_RAW) + 5 + rel
        if TX_VA <= t < TX_END:
            seeds.add(t)
for v in VTSET:
    j = 0
    while j <= 400:
        f = dw(v + 4 * j)
        if f is None or not (TX_VA <= f < TX_END):
            break
        seeds.add(f)
        j += 1
seen = bytearray(TX_LEN)
work = deque(sorted(seeds))
while work:
    va = work.popleft()
    while TX_VA <= va < TX_END and not seen[va - TX_VA]:
        o = TX_RAW + (va - TX_VA)
        ins = next(md.disasm(B[o:o + 16], va, count=1), None)
        if ins is None:
            break
        seen[va - TX_VA] = ins.size
        mn, ops = ins.mnemonic, ins.op_str
        nxt = va + ins.size
        if mn.startswith('j') and mn != 'jmp':
            m = re.match(r'^0x([0-9a-f]+)$', ops)
            if m:
                t = int(m.group(1), 16)
                if TX_VA <= t < TX_END:
                    work.append(t)
            va = nxt
            continue
        if mn == 'jmp':
            m = re.match(r'^0x([0-9a-f]+)$', ops)
            if m:
                t = int(m.group(1), 16)
                if TX_VA <= t < TX_END:
                    work.append(t)
            break
        if mn in ('ret', 'retq', 'int3', 'hlt', 'iret', 'iretd'):
            break
        va = nxt
print('RD coverage bytes = %d / %d (%.1f%%)' % (sum(seen), TX_LEN, 100.0 * sum(seen) / TX_LEN))

# ---- objdump full coverage store list ----
re_line = re.compile(r'^\s*([0-9a-f]+):\t([a-z][a-z0-9]*)\s*(.*)$')
re_mem = re.compile(r'^(-?0x[0-9a-f]+)?\((%[a-z]{3})\)$')
re_imm = re.compile(r'^\$0x([0-9a-f]+)$')
od = []
for line in subprocess.Popen(['i686-w64-mingw32-objdump', '-d', '--no-show-raw-insn', IMG],
                             stdout=subprocess.PIPE, text=True, bufsize=1 << 20).stdout:
    m = re_line.match(line)
    if not m:
        continue
    va = int(m.group(1), 16)
    if not (TX_VA <= va < TX_END):
        continue
    mn, ops = m.group(2), m.group(3).strip()
    od.append((va, mn, ops))
print('objdump lines in .text = %d' % len(od))

raw_store = []
for (va, mn, ops) in od:
    if not mn.startswith('mov') or ',' not in ops:
        continue
    a, b = [x.strip() for x in ops.split(',', 1)]
    mi = re_imm.match(a)
    mm = re_mem.match(b)
    if mi and mm:
        raw_store.append((va, mm.group(2), int(mm.group(1), 16) if mm.group(1) else 0, int(mi.group(1), 16)))
print('objdump mov-imm-to-mem sites = %d' % len(raw_store))

validated = [s for s in raw_store if 0 <= s[0] - TX_VA < TX_LEN and seen[s[0] - TX_VA]]
print('... of which at an RD-validated instruction start = %d (rejected %d desync artifacts)' % (
    len(validated), len(raw_store) - len(validated)))
vst = [s for s in validated if s[3] in VTSET]
print('A6 store sites writing a vtable = %d ; distinct VTs = %d / 1214' % (len(vst), len(set(s[3] for s in vst))))
ex = [s for s in vst if s[2] == off_of(s[3])]
print('A6 strict disp == COL.offset : %d / %d = %.1f%%' % (len(ex), len(vst), 100.0 * len(ex) / len(vst)))

# ---- base register resolution on the validated instruction stream ----
text_order = sorted(set(s[0] for s in validated))
allva = [va for va in range(TX_VA, TX_END) if seen[va - TX_VA]]
POS = {va: i for i, va in enumerate(allva)}
def insn_at(va):
    return next(md.disasm(B[TX_RAW + va - TX_VA: TX_RAW + va - TX_VA + 16], va, count=1), None)
def resolve(va, reg, maxsteps=40):
    i = POS.get(va)
    if i is None:
        return ('nopos', 0)
    j = i - 1
    steps = 0
    while j >= 0 and steps < maxsteps:
        a = allva[j]
        ins = insn_at(a)
        if ins is None:
            j -= 1
            continue
        mn, ops = ins.mnemonic, ins.op_str
        if mn in ('ret', 'int3', 'hlt') or mn.startswith('j') or mn == 'call':
            return ('barrier', 0)
        m = re.match(r'^%?([a-z]{2,3}), \[([a-z]{2,3})(?: \+ (0x[0-9a-f]+))?\]$', ops)
        if mn == 'lea' and m and m.group(1) == reg:
            d = int(m.group(3), 16) if m.group(3) else 0
            return ('lea', d)
        m = re.match(r'^(0x[0-9a-f]+), %?([a-z]{2,3})$', ops)
        if mn in ('add', 'sub') and m and m.group(2) == reg:
            v = int(m.group(1), 16)
            return (mn, v if mn == 'add' else -v)
        if mn.startswith('mov') and ops.endswith(', %' + reg):
            return ('mov', 0)
        if re.search(r'%' + reg + r'\b', ops.split(',')[-1]):
            return ('overwrite', 0)
        j -= 1
        steps += 1
    return ('none', 0)

res = Counter()
expl = []
unexpl = []
for s in vst:
    if s[2] == off_of(s[3]):
        res['exact'] += 1
        continue
    k, d = resolve(s[0], s[1])
    if k in ('lea', 'add', 'sub') and d != 0 and (s[2] + d == off_of(s[3]) or s[2] - d == off_of(s[3])):
        res['preoffset'] += 1
        expl.append((s, k, d))
    else:
        res['unresolved_' + k] += 1
        unexpl.append((s, k, d))
print()
print('A6 base-register resolution: %s' % dict(res))
print('A6 pre-offset explained sites (base reg was object+N):')
for s, k, d in expl:
    print('   0x%x base=%%%s disp=%d %s=%d imm=0x%x off=%d' % (s[0], s[1], s[2], k, d, s[3], off_of(s[3])))
print('A6 still unexplained (sample 20):')
for s, k, d in unexpl[:20]:
    print('   0x%x base=%%%s disp=%d %s=%d imm=0x%x off=%d %s' % (
        s[0], s[1], s[2], k, d, s[3], off_of(s[3]), (NAME.get(dw(s[3] - 4)) or '?')[:34]))

# VT-level
stv = set(s[3] for s in vst)
okset = set(s[3] for s in ex) | set(s[3] for s, _, _ in expl)
print()
print('A6 VT-level final: stored=%d / 1214 ; satisfying law=%d ; violating=%d ; never-stored=%d' % (
    len(stv), len(okset & stv), len(stv - okset), 1214 - len(stv)))
print('A6 violating VTs: %s' % [(hex(v), NAME.get(dw(v - 4), '?')[:34], off_of(v)) for v in sorted(stv - okset)])
