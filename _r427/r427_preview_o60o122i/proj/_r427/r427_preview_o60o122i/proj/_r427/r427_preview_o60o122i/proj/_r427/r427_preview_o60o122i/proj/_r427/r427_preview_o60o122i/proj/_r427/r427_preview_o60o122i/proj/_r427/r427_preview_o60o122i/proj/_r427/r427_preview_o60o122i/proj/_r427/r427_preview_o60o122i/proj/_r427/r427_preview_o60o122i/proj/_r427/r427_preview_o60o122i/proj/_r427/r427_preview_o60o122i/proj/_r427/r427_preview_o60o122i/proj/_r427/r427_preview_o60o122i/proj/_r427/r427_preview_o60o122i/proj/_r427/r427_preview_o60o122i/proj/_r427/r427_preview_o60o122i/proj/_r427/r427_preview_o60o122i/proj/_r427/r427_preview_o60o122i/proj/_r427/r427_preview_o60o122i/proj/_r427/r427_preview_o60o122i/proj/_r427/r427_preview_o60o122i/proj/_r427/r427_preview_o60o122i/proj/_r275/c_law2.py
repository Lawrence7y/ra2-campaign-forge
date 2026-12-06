# c_law2.py -- A6/A7 re-measure using objdump recursive-descent disassembly (streamed, no OOM)
import subprocess, struct, json, re, sys
from collections import defaultdict, Counter

IMG = 'ra2bench/gamemd.exe'
B = open(IMG, 'rb').read()
SECS = [('.text', 0x401000, 0x3df38d, 0x1000, 0x3e0000),
        ('.rdata', 0x7e1000, 0x30074, 0x3e1000, 0x31000),
        ('.data', 0x812000, 0x367be4, 0x412000, 0x6c000),
        ('.rsrc', 0xb7a000, 0x18128, 0x47e000, 0x19000),
        ('.detour', 0xb93000, 0x2718, 0x497000, 0x3000)]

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
COLS = set(x[0] for x in C['COLS'])
COLNAME = {x[0]: x[2] for x in C['COLS']}
VT = C['VT']
VTSET = set(VT)
SYM = json.load(open('out/reverse/symbols.json'))['classes']
SYMVT = set(int(r['vtable_va'], 16) for r in SYM.values() if r.get('vtable_va'))
SECOND = sorted(VTSET - SYMVT)
VTNAME = {}
for v in VT:
    VTNAME[v] = COLNAME.get(dw(v - 4), '?')

re_line = re.compile(r'^\s*([0-9a-f]+):\t([a-z][a-z0-9]*)\s*(.*)$')
re_mem = re.compile(r'^(-?0x[0-9a-f]+)?\((%[a-z]{3}(?:,%[a-z]{3},\d)?)\)$')
re_imm = re.compile(r'^\$0x([0-9a-f]+)$')

stores = []   # (site, basereg, disp, imm)
immops = []   # (site, imm) every $0x... operand in .text
lines = 0
p = subprocess.Popen(['i686-w64-mingw32-objdump', '-d', '--no-show-raw-insn', IMG],
                     stdout=subprocess.PIPE, text=True, bufsize=1 << 20)
for line in p.stdout:
    lines += 1
    m = re_line.match(line)
    if not m:
        continue
    va = int(m.group(1), 16)
    if not (0x401000 <= va < 0x401000 + 0x3df38d):
        continue
    mn, ops = m.group(2), m.group(3).strip()
    if ',' not in ops:
        # single operand: push $imm etc.
        mi = re_imm.match(ops)
        if mi:
            immops.append((va, int(mi.group(1), 16)))
        continue
    a, b = ops.split(',', 1)
    a, b = a.strip(), b.strip()
    mi = re_imm.match(a)
    if mi:
        immops.append((va, int(mi.group(1), 16)))
    mi2 = re_imm.match(b)
    if mi2:
        immops.append((va, int(mi2.group(1), 16)))
    if mn.startswith('mov') and mi:
        mm = re_mem.match(b)
        if mm:
            disp = int(mm.group(1), 16) if mm.group(1) else 0
            reg = mm.group(2)
            stores.append((va, reg, disp, int(mi.group(1), 16)))
p.wait()
print('objdump lines=%d  parsed store-imm=%d  immediate operands=%d (distinct values %d)' % (
    lines, len(stores), len(immops), len(set(v for _, v in immops))))

immref = defaultdict(list)
for site, v in immops:
    if v in VTSET:
        immref[v].append(site)

vstored = set(s[3] for s in stores if s[3] in VTSET)
print('A6 store sweep: VTs stored by a mov-imm at least once = %d / %d' % (len(vstored), len(VTSET)))

# strict law: disp == COL.offset
strict_ok = strict_bad = 0
recs = []
for (site, reg, disp, im) in stores:
    if im not in VTSET:
        continue
    col = dw(im - 4)
    off = dw(col + 4) if col in COLS else None
    recs.append((site, reg, disp, im, off))
    if off is not None and disp == off:
        strict_ok += 1
    else:
        strict_bad += 1
print('A6 strict disp==COL.offset : ok=%d bad=%d (of %d)' % (strict_ok, strict_bad, len(recs)))

# group-level law: within (base register, 4KB page) find constant k with disp == off + k
grp = defaultdict(list)
for r in recs:
    if r[4] is None:
        continue
    grp[(r[1], r[0] >> 12)].append(r)
full, part, zero_k = 0, 0, 0
fails = []
for k, rs in grp.items():
    if len(rs) < 1:
        continue
    ks = Counter(r[2] - r[4] for r in rs)
    kbest, cnt = ks.most_common(1)[0]
    if cnt == len(rs):
        full += 1
        if kbest != 0:
            zero_k += 1
    else:
        part += 1
        if len(rs) >= 2:
            fails.append((k, len(rs), ks.most_common(3),
                          [(hex(r[0]), r[2], r[4], hex(r[3])) for r in rs[:4]]))
print('A6 group law (base-reg,page): groups=%d fully-consistent=%d (of which k!=0: %d) inconsistent=%d' % (
    len(grp), full, zero_k, part))
for f in fails[:8]:
    print('A6 GROUPFAIL %s n=%d top=%s sample=%s' % (hex(f[0][1] << 12), f[1], f[2], f[3]))

# VT-level: VT stored only at sites whose group is fully consistent with a single k
grp_ok = set()
for k, rs in grp.items():
    ks = Counter(r[2] - r[4] for r in rs)
    if ks.most_common(1)[0][1] == len(rs):
        for r in rs:
            grp_ok.add(r[3])
print('A6 VT-level: stored VTs whose every store lies in a consistent group = %d / %d' % (
    len(grp_ok & vstored), len(vstored)))
viol = sorted(vstored - grp_ok)
print('A6 VT-level violators = %d : %s' % (len(viol), [VTNAME[v] for v in viol][:20]))

# ---- A7 ----
hits = [v for v in SECOND if v in immref]
print('A7 secondary VTs with a 32-bit immediate reference in .text : %d / %d' % (len(hits), len(SECOND)))
print('A7 total reference sites : %d' % sum(len(immref[v]) for v in hits))
miss3 = [v for v in SECOND if v not in immref]
print('A7 misses = %d : %s' % (len(miss3), [(hex(v), VTNAME[v]) for v in miss3[:10]]))
hs = sum(1 for v in SYMVT if v in immref)
print('A7 contrast symbols.json 954 VTs with imm reference : %d' % hs)
# negative controls
import random
random.seed(275)
def randaddr(lo, hi, n):
    out = []
    tries = 0
    while len(out) < n and tries < n * 50:
        tries += 1
        va = lo + 4 * random.randrange(0, (hi - lo) // 4)
        if va in VTSET or dw(va) in COLS:
            continue
        out.append(va)
    return out
for nm, lo, hi in (('.rdata', 0x7e1000, 0x7e1000 + 0x30000), ('.data', 0x812000, 0x812000 + 0x6c000),
                   ('.text', 0x401000, 0x401000 + 0x3df000)):
    pool = randaddr(lo, hi, 260)
    h = sum(1 for v in pool if v in immref)
    print('A7 CONTROL %d random %s addrs with imm reference in .text : %d (%.1f%%)' % (len(pool), nm, h, 100.0 * h / len(pool)))
# control: dword-byte-occurrence anywhere in .text (loosest possible criterion)
raw_hit = sum(1 for v in SECOND if struct.pack('<I', v) in B[0x1000:0x1000 + 0x3df38d])
pool = randaddr(0x7e1000, 0x7e1000 + 0x30000, 260)
raw_ctl = sum(1 for v in pool if struct.pack('<I', v) in B[0x1000:0x1000 + 0x3df38d])
print('A7 CONTROL4 byte-occurrence criterion: secondary=%d/260 ; random .rdata=%d/%d' % (raw_hit, raw_ctl, len(pool)))
json.dump({'recs': recs}, open('_r275/c_stores2.json', 'w'))
