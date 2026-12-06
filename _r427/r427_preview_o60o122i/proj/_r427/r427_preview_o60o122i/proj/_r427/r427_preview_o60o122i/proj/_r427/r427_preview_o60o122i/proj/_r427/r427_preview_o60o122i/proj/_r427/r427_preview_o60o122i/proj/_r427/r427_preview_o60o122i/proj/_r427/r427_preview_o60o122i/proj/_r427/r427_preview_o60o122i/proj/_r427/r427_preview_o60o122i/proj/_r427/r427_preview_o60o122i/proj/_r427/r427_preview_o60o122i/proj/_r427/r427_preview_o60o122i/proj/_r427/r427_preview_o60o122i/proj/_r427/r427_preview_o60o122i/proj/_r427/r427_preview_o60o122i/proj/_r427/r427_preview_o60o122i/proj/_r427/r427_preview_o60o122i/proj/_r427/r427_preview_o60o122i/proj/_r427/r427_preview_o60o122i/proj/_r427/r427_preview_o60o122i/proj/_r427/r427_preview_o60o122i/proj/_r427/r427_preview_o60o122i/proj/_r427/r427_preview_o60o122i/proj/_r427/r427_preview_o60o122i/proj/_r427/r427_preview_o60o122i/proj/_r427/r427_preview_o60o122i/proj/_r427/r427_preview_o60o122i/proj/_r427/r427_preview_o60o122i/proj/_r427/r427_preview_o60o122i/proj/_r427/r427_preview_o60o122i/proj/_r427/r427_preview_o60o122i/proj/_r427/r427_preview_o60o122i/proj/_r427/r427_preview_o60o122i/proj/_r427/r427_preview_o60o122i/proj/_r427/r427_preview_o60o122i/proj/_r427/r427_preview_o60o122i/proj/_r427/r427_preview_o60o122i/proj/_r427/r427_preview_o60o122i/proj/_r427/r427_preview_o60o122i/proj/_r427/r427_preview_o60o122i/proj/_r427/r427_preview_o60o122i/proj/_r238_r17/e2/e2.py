#!/usr/bin/env python3
# R238-E2 independent MSVC RTTI tail-structure measurement (read-only).
# Layout (empirically recovered):
#   TypeDescriptor (TD): sig@+0, ..., name(.?A)@+8  -> TD VA = strVA-8
#   COL 0x18: sig@+0(0), mdisp@+4, ?@+8, pTD@+0xc, pCHD@+0x10, ?@+0x14
#   CHD 0x10: sig@+0, attr@+4, num@+8, pBCA@+0xc
#   BCA  : array of num dword pointers to BCD records
#   BCD 0x18: pTD@+0, numContained@+4, mdisp@+8, pdisp@+0xc(0xffffffff), vdisp@+0x10
import sys, re, collections, hashlib
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r237_r17')
import lib

D = lib.DATA

def va_of_off(o):
    for n, sva, vs, raw, rs, base in lib.SECS:
        if raw <= o < raw + rs:
            return base + (o - raw)
    return None

TDVAS = frozenset(va_of_off(m.start()) - 8
                  for m in re.finditer(rb'\.\?A', D)
                  if va_of_off(m.start()) is not None)

def is_td(v):
    return v in TDVAS

def dword(va):
    return lib.dword(va)

# ---- enumerate COLs in .rdata and .data ----
COLS = []
scanned = 0
for sec in lib.SECS:
    if sec[0] not in ('.rdata', '.data'):
        continue
    va0, va1 = sec[5], sec[5] + sec[4]
    for p in range(va0, va1 - 0x17, 4):
        scanned += 1
        if dword(p) != 0:
            continue
        pt = dword(p + 0xc)
        if not is_td(pt):
            continue
        pc = dword(p + 0x10)
        if pc is None:
            continue
        num = dword(pc + 8)
        if num is None or not (1 <= num <= 64):
            continue
        COLS.append((p, pt, pc, num))
COLS.sort()
TDSET = set(c[1] for c in COLS)

# ---- task 2: CHD back-reference / adjacency ----
# The card's stated baseline 0 was a broken assertion. Three distinct readings:
#   (A) back-reference FIELD dword(chd+0x10)==col  -> 0 (CHD+0x10 is pBaseClassArray)
#   (B) address arithmetic chd+0x10==col           -> 954 (primary COL per TD)
#   (C) dword(chd)==0 (valid MSVC CHD signature)   -> 1214 (all)
t2_field = sum(1 for c, pt, pc, num in COLS if dword(pc + 0x10) == c)
t2_adj = sum(1 for c, pt, pc, num in COLS if pc + 0x10 == c)
t2_sig = sum(1 for c, pt, pc, num in COLS if dword(pc) == 0)
t2_samples = [(hex(c), hex(pc), c - pc, hex(dword(pc) or 0), hex(dword(pc + 0x10) or 0))
              for c, pt, pc, num in COLS[:8]]

# ---- task 3: chd - (bca + 4*num) ----
h3 = collections.Counter()
h3_samples = []
for c, pt, pc, num in COLS:
    bca = dword(pc + 0xc)
    diff = pc - (bca + 4 * num)
    h3[diff] += 1
    if len(h3_samples) < 8:
        h3_samples.append((hex(c), hex(pc), num, hex(bca), diff))

# ---- task 4: BCD shape ----
def is_bcd(e):
    tp = dword(e)
    nc = dword(e + 4)
    pd = dword(e + 0xc)
    return is_td(tp) and nc is not None and 0 <= nc <= 64 and pd == 0xffffffff

def bcd_tuple(e):
    return (dword(e), dword(e + 4), dword(e + 8), dword(e + 0xc), dword(e + 0x10))

bcd_total = 0
bcd_ok = 0
bcd_bad = []
for c, pt, pc, num in COLS:
    bca = dword(pc + 0xc)
    if bca is None:
        continue
    for i in range(num):
        e = bca + 4 * i
        # dword at bca+4*i is the BCD pointer
        e = dword(e)
        bcd_total += 1
        if is_bcd(e):
            bcd_ok += 1
        elif len(bcd_bad) < 10:
            bcd_bad.append((hex(c), hex(e), bcd_tuple(e)))

# ---- group by TD ----
bytd = collections.defaultdict(list)
for row in COLS:
    bytd[row[1]].append(row)

# ---- task 5/6 ----
t5_ok = 0
t5_no_primary = 0
t5_bad = []
h6 = collections.Counter()
for td, rows in bytd.items():
    all_md = set(dword(r[0] + 4) for r in rows)
    prim = [r for r in rows if dword(r[0] + 4) == 0]
    if len(prim) != 1:
        t5_no_primary += 1
        if len(t5_bad) < 10:
            t5_bad.append(('primary_count', hex(td), repr(lib.cstr(td + 8)), len(prim)))
    if not prim:
        continue
    c, ptd, pc, num = prim[0]
    bca = dword(pc + 0xc)
    mdset = set()
    own = 0
    if bca is not None:
        for i in range(num):
            e = dword(bca + 4 * i)
            mdset.add(dword(e + 8))
            if dword(e) == td:
                own += 1
    h6[own] += 1
    if all_md <= mdset:
        t5_ok += 1
    elif len(t5_bad) < 10:
        t5_bad.append(('uncovered', hex(td), repr(lib.cstr(td + 8)),
                       sorted(all_md), sorted(mdset)))

# ---- task 7 ----
h7 = collections.Counter(len(v) for v in bytd.values())

h = hashlib.sha256(open('/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe', 'rb').read()).hexdigest()

print('=== R238-E2 MEASUREMENT ===')
print('TARGET_SHA256:', h)
print('SCANNED_DWORDS:', scanned)
print('T1 COL_TOTAL: %d' % len(COLS))
print('T1 TD_TOTAL: %d' % len(TDSET))
print('T2 field dword(chd+0x10)==col: %d / %d' % (t2_field, len(COLS)))
print('T2 adjacency chd+0x10==col (REAL): %d / %d' % (t2_adj, len(COLS)))
print('T2 CHD signature dword(chd)==0: %d / %d' % (t2_sig, len(COLS)))
print('T2 samples(col,chd,col-chd,dword(chd),dword(chd+0x10)): %s' % t2_samples)
print('T3 hist(chd-(bca+4*num)): %s' % dict(sorted(h3.items())))
print('T3 samples(col,chd,num,bca,diff): %s' % h3_samples)
print('T4 bcd_total: %d' % bcd_total)
print('T4 bcd_ok: %d' % bcd_ok)
print('T4 ratio: %.6f' % (bcd_ok / bcd_total if bcd_total else 0))
print('T4 bad_samples: %s' % bcd_bad)
print('T5 covered_TD: %d / %d' % (t5_ok, len(bytd)))
print('T5 no_unique_mdisp0_primary: %d' % t5_no_primary)
print('T5 bad_samples: %s' % t5_bad)
print('T6 own_TD_in_BCA_hist: %s' % dict(sorted(h6.items())))
print('T7 col_per_TD_hist: %s' % dict(sorted(h7.items())))

results = []
def check(name, measured, expected, note=''):
    ok = (measured == expected)
    results.append(ok)
    print('CHECK %-28s measured=%s expected=%s %s %s' %
          (name, measured, expected, 'PASS' if ok else 'FAIL', note))
check('T1_COL_TOTAL', len(COLS), 1214)
check('T1_TD_TOTAL', len(TDSET), 954)
check('T2_CHD_signature', t2_sig, 1214)
check('T2_field_backref', t2_field, 0, '(CHD+0x10 is pBCA, not a back-ref)')
check('T2_adjacency_real', t2_adj, 954, '(real value; card baseline 0 was broken)')
check('T3_diff_values_set', set(h3.keys()), {4, 8})
check('T4_bcd_total_eq_sum_num', bcd_total, sum(r[3] for r in COLS))
check('T4_all_bcd_valid', bcd_ok, bcd_total)
check('T7_hist', dict(h7), {1: 860, 2: 10, 3: 6, 4: 76, 5: 1, 7: 1})
print('SUMMARY %d/%d checks PASS' % (sum(results), len(results)))
print('FINAL: %s' % ('PASS' if all(results) else 'FAIL'))
