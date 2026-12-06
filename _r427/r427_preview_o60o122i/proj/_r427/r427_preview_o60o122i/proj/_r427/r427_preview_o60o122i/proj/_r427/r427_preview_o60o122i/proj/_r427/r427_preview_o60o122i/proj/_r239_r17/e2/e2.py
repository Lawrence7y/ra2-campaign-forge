#!/usr/bin/env python3
# R239-E2 independent recheck: owner classification of the 0x18 slot at
# q = pBaseClassArray - 0x18 for TDs with exactly one COL and an empty own block.
# Static-only: PE dword reads via the existing _r237_r17/lib.py reader.
import sys, re, hashlib, struct
from collections import Counter, defaultdict

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r237_r17')
import lib

PEPATH = ROOT + '/ra2bench/gamemd.exe'
D = lib.DATA
dword = lib.dword
cstr = lib.cstr
SECS = lib.SECS


def va_of_off(o):
    for name, sva, vs, raw, rs, base in SECS:
        if raw <= o < raw + rs:
            return base + (o - raw)
    return None


def in_init(va):
    for name, sva, vs, raw, rs, base in SECS:
        if name in ('.rdata', '.data') and base <= va < base + rs:
            return True
    return False


def is_dotsname(va):
    if not in_init(va):
        return None
    s = cstr(va)
    if s and s.startswith(b'.?A'):
        return s.decode('latin1', 'replace')
    return None


# TD VA = .?A string VA - 8, same convention as R238-E2.
TDVAS = frozenset(va_of_off(m.start()) - 8
                  for m in re.finditer(rb'\.\?A', D)
                  if va_of_off(m.start()) is not None and va_of_off(m.start()) - 8 is not None)

# Enumerate COL records: sig==0, pTD in TD set, CHD num in [1,64].
COLS = []
for name, sva, vs, raw, rs, base in SECS:
    if name not in ('.rdata', '.data'):
        continue
    for p in range(base, base + rs - 0x17, 4):
        if dword(p) != 0:
            continue
        pt = dword(p + 0xc)
        if pt not in TDVAS:
            continue
        pc = dword(p + 0x10)
        if pc is None:
            continue
        num = dword(pc + 8)
        if num is None or not (1 <= num <= 64):
            continue
        COLS.append((p, pt, pc, num))
COLS.sort()

bytd = defaultdict(list)
col_addr_to_td = {}
for p, pt, pc, num in COLS:
    bytd[pt].append((p, pt, pc, num))
    col_addr_to_td[p] = pt

primary = {}
for pt, rows in bytd.items():
    prim = [r for r in rows if dword(r[0] + 4) == 0]
    if len(prim) == 1:
        primary[pt] = prim[0]

# BCD addresses referenced by each TD's primary BCA.
bcdrefs = {}
for pt, (c, ptd, pc, num) in primary.items():
    bca = dword(pc + 0xc)
    refs = set()
    if bca is not None:
        for i in range(num):
            b = dword(bca + 4 * i)
            if b is not None:
                refs.add(b)
    bcdrefs[pt] = refs

# T1: exactly one COL for the TD and the own record block is empty.
# Walk downward from q = bca - 0x18; continue while the slot is one of the
# TD's own COLs or a BCD address present in the TD's BCA; stop otherwise.
t1 = []
for pt, rows in bytd.items():
    if pt not in primary or len(rows) != 1:
        continue
    c, ptd, pc, num = primary[pt]
    bca = dword(pc + 0xc)
    if bca is None:
        continue
    q = bca - 0x18
    cset = {r[0] for r in rows}
    bset = bcdrefs[pt]
    if q in cset or q in bset:
        continue  # own record block is non-empty
    t1.append((pt, c, pc, bca, q))

# T2 classification of the stopping slot q.
cat = Counter()
sub = Counter()
samples = defaultdict(list)
for pt, c, pc, bca, q in t1:
    owner = col_addr_to_td.get(q)
    if owner is not None:
        cat['C1'] += 1
        samples['C1'].append((q, pt, owner))
        continue
    ptd = dword(q) if q is not None else None
    nm = is_dotsname(ptd) if ptd is not None else None
    if nm is not None:
        nb = dword(q + 4)
        md = dword(q + 8)
        pd = dword(q + 0xc)
        reasons = []
        if nb is not None and nb > 64:
            reasons.append('numContainedBases>64')
            sub['numContainedBases>64'] += 1
        if md is not None and md > 0x40000:
            reasons.append('mdisp>0x40000')
            sub['mdisp>0x40000'] += 1
        if pd != 0xffffffff:
            reasons.append('pdisp!=0xffffffff')
            sub['pdisp!=0xffffffff'] += 1
        if reasons:
            cat['C2'] += 1
            samples['C2'].append((q, ptd, nm, nb, md, pd, reasons))
            continue
    cat['C3'] += 1
    samples['C3'].append((q, ptd, nm, in_init(ptd) if ptd is not None else False))

raw = open(PEPATH, 'rb').read()

lines = []
def out(s=''):
    lines.append(str(s))
    print(s)

out('=== R239-E2 MEASUREMENT ===')
out('TARGET: ' + PEPATH)
out('SIZE: %d' % len(raw))
out('SHA256: ' + hashlib.sha256(raw).hexdigest())
out('COL_TOTAL: %d' % len(COLS))
out('TD_WITH_COL: %d' % len(bytd))
out('TD_WITH_PRIMARY_COL: %d' % len(primary))
out('COL_PER_TD_HIST: %s' % dict(sorted(Counter(len(v) for v in bytd.values()).items())))
out('T1_single_COL_empty_own_block: %d' % len(t1))
out('T2_category_counts: ' + repr(dict(sorted(cat.items()))))
out('T2_subreason_counts: ' + repr(dict(sorted(sub.items()))))
out('T2_sum: %d' % sum(cat.values()))
for k in ('C1', 'C2', 'C3', 'C4'):
    out('T2_%s_sample_addrs: %s' % (k, [hex(x[0]) for x in samples[k][:5]]))

for k in ('C2', 'C3'):
    out('T3_%s_HEX_SAMPLES:' % k)
    for x in samples[k][:5]:
        q = x[0]
        ptd = dword(q) if q is not None else None
        qhex = lib.bytes_at(q, 0x18).hex() if q is not None else '未取得'
        phex = lib.bytes_at(ptd, 0x20).hex() if (ptd is not None and in_init(ptd)) else '未取得'
        out('  q=%08x q18=%s pTD=%08x pTD20=%s' % (q, qhex, ptd if ptd is not None else 0, phex))

open(ROOT + '/_r239_r17/e2/results.txt', 'w', encoding='utf-8').write('\n'.join(lines) + '\n')
