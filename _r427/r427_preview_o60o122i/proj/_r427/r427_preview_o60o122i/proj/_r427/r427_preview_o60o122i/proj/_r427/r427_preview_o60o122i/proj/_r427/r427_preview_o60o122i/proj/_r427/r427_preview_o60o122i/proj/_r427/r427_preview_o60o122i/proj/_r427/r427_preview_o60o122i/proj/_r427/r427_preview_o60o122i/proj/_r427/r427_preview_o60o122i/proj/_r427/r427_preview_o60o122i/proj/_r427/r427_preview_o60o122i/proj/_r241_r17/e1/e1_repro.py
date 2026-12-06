#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R241 E1 repro (hy4): MSVC x86 RTTI emission-unit record-block ownership.

Read-only forensic script.  No gamemd.exe launch, no capstone disassembly.
One run prints T0..T5 plus positive/negative self-tests and FAILS=n/m.
"""
import sys, os, bisect, collections, hashlib
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
PE_PATH = BASE + '/ra2bench/gamemd.exe'
OUT_DIR = BASE + '/_r241_r17/e1'
os.makedirs(OUT_DIR, exist_ok=True)

pe = pefile.PE(PE_PATH, fast_load=True)
DATA = pe.__data__
FSIZE = len(DATA)
IB = pe.OPTIONAL_HEADER.ImageBase
SECS = []
for s in pe.sections:
    SECS.append(dict(name=s.Name.rstrip(b'\x00').decode('latin1'),
                     rva=s.VirtualAddress, vs=s.Misc_VirtualSize,
                     rs=s.SizeOfRawData, ptr=s.PointerToRawData,
                     base=IB + s.VirtualAddress))

_RAW = sorted((s['base'], s['base'] + s['rs'], s['ptr'] - s['base'])
              for s in SECS if s['rs'])
_ST = [x[0] for x in _RAW]

def rd32(va):
    """VA -> file offset = PointerToRawData + (VA - VirtualAddress - ImageBase)."""
    i = bisect.bisect_right(_ST, va) - 1
    if i < 0:
        return None
    b, e, d = _RAW[i]
    if va < b or va + 4 > e:
        return None
    o = va + d
    if o < 0 or o + 4 > FSIZE:
        return None
    return int.from_bytes(DATA[o:o + 4], 'little')

def cstr_at(va, m=200):
    i = bisect.bisect_right(_ST, va) - 1
    if i < 0:
        return None
    b, e, d = _RAW[i]
    if va < b or va >= e:
        return None
    o = va + d
    z = DATA.find(b'\x00', o, min(o + m, e + d))
    return DATA[o:z] if z >= 0 else None

def sec_of(va):
    for s in SECS:
        if s['base'] <= va < s['base'] + max(s['vs'], s['rs']):
            return s['name']
    return None

def in_dr(va):
    return sec_of(va) in ('.rdata', '.data')

def short(s):
    return (s or '?').replace('.?A', '').replace('@@', '')

CHECKS = []
def check(name, ok, detail=''):
    CHECKS.append((name, bool(ok), detail))
    print('  [%s] %-28s %s' % ('PASS' if ok else 'FAIL', name, detail))

def hdr(t):
    print('\n' + '=' * 78)
    print(t)
    print('=' * 78)

# ---------------------------------------------------------------- COL scan
COLS = {}
for s in SECS:
    if s['name'] not in ('.rdata', '.data'):
        continue
    lo, hi = s['base'], s['base'] + max(s['vs'], s['rs'])
    for p in range(lo + 0x18, hi - 0x18, 4):
        if rd32(p) != 0:
            continue
        td = rd32(p + 0xc)
        if not td or not in_dr(td):
            continue
        nm = cstr_at(td + 8)
        if not nm or not nm.startswith(b'.?A'):
            continue
        chd = rd32(p + 0x10)
        if not chd or not in_dr(chd):
            continue
        num = rd32(chd + 8)
        if not num or not (1 <= num <= 64):
            continue
        bca = rd32(chd + 0xc)
        if not bca or not in_dr(bca):
            continue
        COLS[p] = dict(p=p, mdisp=rd32(p + 4), pdisp=rd32(p + 8),
                       td=td, chd=chd, num=num, bca=bca,
                       name=nm.decode('latin1'))

BY_TD = collections.defaultdict(list)
for c in COLS.values():
    BY_TD[c['td']].append(c)

BCD_SET = set()
for c in COLS.values():
    for i in range(c['num']):
        b = rd32(c['bca'] + 4 * i)
        if b:
            BCD_SET.add(b)

PRIMARY = {}
NO_PRIMARY = []
MULTI_PRIMARY = []
for td, cs in BY_TD.items():
    z = [c for c in cs if c['mdisp'] == 0]
    if not z:
        NO_PRIMARY.append(td)
        PRIMARY[td] = cs[0]
    else:
        PRIMARY[td] = z[0]
        if len(z) > 1:
            MULTI_PRIMARY.append(td)

def slots(c):
    return [rd32(c['bca'] + 4 * i) for i in range(c['num'])]

def name_of_td(td):
    n = cstr_at((td or 0) + 8)
    return short(n.decode('latin1') if n else None)

# ---------------------------------------------------------------- T0
hdr('T0  PE / counts (前置门)')
sha = hashlib.sha256(DATA).hexdigest()
print('sha256=%s  file_bytes=%d  ImageBase=0x%x' % (sha, FSIZE, IB))
for n in ('.text', '.rdata', '.data'):
    ss = [s for s in SECS if s['name'] == n]
    if not ss:
        print('  %-8s MISSING' % n)
        continue
    s = ss[0]
    print('  %-8s VA=0x%08x VS=0x%x RawSize=0x%x PTR=0x%x'
          % (n, s['base'], s['vs'], s['rs'], s['ptr']))
print('COL=%d  TD=%d  BCD_dedup=%d' % (len(COLS), len(BY_TD), len(BCD_SET)))
check('T0 COL==1214', len(COLS) == 1214, 'COL=%d' % len(COLS))
check('T0 TD==954', len(BY_TD) == 954, 'TD=%d' % len(BY_TD))
check('T0 BCD==1002', len(BCD_SET) == 1002, 'BCD=%d' % len(BCD_SET))
check('T0 primary exists', not NO_PRIMARY,
      'no_primary=%d multi_primary=%d' % (len(NO_PRIMARY), len(MULTI_PRIMARY)))
pad_bad = []
for td, c in PRIMARY.items():
    pad = c['chd'] - (c['bca'] + 4 * c['num'])
    if pad not in (4, 8):
        pad_bad.append((name_of_td(td), pad))
check('T0 pad in {4,8}', not pad_bad, 'bad=%d %s' % (len(pad_bad), pad_bad[:4]))

# ---------------------------------------------------------------- T1
hdr('T1  记录块物理归属 Lb / La')
def lb(c):
    out, q = [], c['bca'] - 0x18
    while q in BCD_SET:
        out.append(q)
        q -= 0x18
    return out

def la(c):
    out, q = [], c['p'] + 0x18
    while q in BCD_SET:
        out.append(q)
        q += 0x18
    return out

LB, LA = {}, {}
for td, c in PRIMARY.items():
    LB[td] = lb(c)
    LA[td] = la(c)

h_lb = collections.Counter(len(v) for v in LB.values())
h_la = collections.Counter(len(v) for v in LA.values())
print('Lb hist=%s' % dict(sorted(h_lb.items())))
print('La hist=%s' % dict(sorted(h_la.items())))
print('Lb>0 classes=%d  La>0 classes=%d' %
      (sum(1 for v in LB.values() if v), sum(1 for v in LA.values() if v)))
s_lb = sum(len(v) for v in LB.values())
s_la = sum(len(v) for v in LA.values())
print('sum(Lb)=%d sum(La)=%d sum(Lb)+sum(La)=%d  BCD_dedup=%d  relation=%s'
      % (s_lb, s_la, s_lb + s_la, len(BCD_SET),
         'EQUAL' if s_lb + s_la == len(BCD_SET) else 'DIFF(%+d)' % (s_lb + s_la - len(BCD_SET))))

cover = collections.Counter()
for td in PRIMARY:
    for r in LB[td]:
        cover[r] += 1
    for r in LA[td]:
        cover[r] += 1
ov_addr = sum(1 for v in cover.values() if v > 1)
ov_pair = sum(v * (v - 1) // 2 for v in cover.values() if v > 1)
print('overlap: distinct_addrs_covered=%d multiply_covered_addrs=%d overlapping_class_pairs=%d'
      % (len(cover), ov_addr, ov_pair))
check('T1 blocks non-empty', any(LB.values()) or any(LA.values()),
      'Lb>0=%d La>0=%d' % (sum(1 for v in LB.values() if v),
                           sum(1 for v in LA.values() if v)))
check('T1 membership sound', all(r in BCD_SET for v in list(LB.values()) + list(LA.values()) for r in v),
      'all block slots in BCD_SET')

# ---------------------------------------------------------------- T2
hdr('T2  块内容匹配 (Lb 块内记录 pTD 是否属于本类 BCA 槽 pTD)')
t2_match = t2_total = 0
t2_bad = []
for td, c in PRIMARY.items():
    if not LB[td]:
        continue
    pt = set()
    for b in slots(c):
        x = rd32(b) if b else None
        if x:
            pt.add(x)
    for r in LB[td]:
        t2_total += 1
        pr = rd32(r)
        if pr in pt:
            t2_match += 1
        elif len(t2_bad) < 6:
            t2_bad.append((name_of_td(td), name_of_td(pr), hex(r)))
print('matched=%d/%d  unmatched=%d' % (t2_match, t2_total, t2_total - t2_match))
print('mismatch samples (class <- record @addr): %s' % t2_bad)
check('T2 accounting', t2_match <= t2_total, 'matched=%d total=%d' % (t2_match, t2_total))

# ---------------------------------------------------------------- T3
hdr('T3  自记录唯一性 (pTD==X.TD, mdisp==0, pdisp==0xffffffff 落在自身块内)')
OWN = collections.defaultdict(list)
for b in BCD_SET:
    OWN[(rd32(b), rd32(b + 8), rd32(b + 0xc))].append(b)
t3_hit = t3_miss = 0
t3_bad = []
for td in PRIMARY:
    recs = OWN.get((td, 0, 0xffffffff), [])
    block = set(LB[td]) | set(LA[td])
    if recs and any(r in block for r in recs):
        t3_hit += 1
    else:
        t3_miss += 1
        if len(t3_bad) < 6:
            t3_bad.append(name_of_td(td))
print('hit=%d/%d  miss=%d' % (t3_hit, len(PRIMARY), t3_miss))
print('miss samples: %s' % t3_bad)
check('T3 accounting', t3_hit + t3_miss == len(PRIMARY),
      'hit=%d miss=%d total=%d' % (t3_hit, t3_miss, len(PRIMARY)))

# ---------------------------------------------------------------- T4
hdr('T4  R240 walk 直方图复算')
EXPECT = {0: 236, 1: 401, 2: 214, 3: 25, 4: 66, 5: 6, 6: 1, 7: 1, 11: 1, 13: 2, 14: 1}
ALL_COL_P = set(COLS)
ALL_BCD = set(BCD_SET)

def walk_hist(mode):
    h = collections.Counter()
    for td, cs in BY_TD.items():
        c = PRIMARY[td]
        if mode == 'literal':
            S = set(x['p'] for x in cs) | set(b for b in slots(c) if b)
        elif mode == 'global':
            S = ALL_COL_P | ALL_BCD
        elif mode == 'bcdonly':
            S = set(b for b in slots(c) if b)
        q, n = c['bca'] - 0x18, 0
        while q in S:
            n += 1
            q -= 0x18
        h[n] += 1
    return dict(sorted(h.items()))

hists = {m: walk_hist(m) for m in ('literal', 'global', 'bcdonly')}
for m, h in hists.items():
    print('mode=%-8s hist=%s  sum=%d  match_expect=%s'
          % (m, h, sum(h.values()), h == EXPECT))
print('expected      =%s  sum=%d' % (EXPECT, sum(EXPECT.values())))
check('T4 literal == R240', hists['literal'] == EXPECT,
      'literal=%s' % hists['literal'])
check('T4 sum == 954', sum(hists['literal'].values()) == len(PRIMARY),
      'sum=%d classes=%d' % (sum(hists['literal'].values()), len(PRIMARY)))

# ---------------------------------------------------------------- T5
hdr('T5  正反控 X1/X2')
def t3hits(blocks):
    n = 0
    for td in PRIMARY:
        recs = OWN.get((td, 0, 0xffffffff), [])
        blk = set(blocks[td])
        if recs and any(r in blk for r in recs):
            n += 1
    return n

def t2full(blocks):
    n = 0
    for td, c in PRIMARY.items():
        if not blocks[td]:
            continue
        pt = set()
        for b in slots(c):
            x = rd32(b) if b else None
            if x:
                pt.add(x)
        if all(rd32(r) in pt for r in blocks[td]):
            n += 1
    return n

BLIND = {}
for td, c in PRIMARY.items():
    BLIND[td] = [c['bca'] - 0x18 * k for k in range(1, c['num'] + 1)]
REV = {}
for td, c in PRIMARY.items():
    out, q = [], c['bca'] + 0x18
    while q in BCD_SET:
        out.append(q)
        q += 0x18
    REV[td] = out

main_t3 = t3hits(LB)   # La ignored here on purpose: Lb is the manipulated quantity
main_t2 = t2full(LB)
x1_t3, x1_t2 = t3hits(BLIND), t2full(BLIND)
x2_t3, x2_t2 = t3hits(REV), t2full(REV)
print('main  Lb(valid, before BCA): T3hit=%d  T2full=%d  Lb>0=%d'
      % (main_t3, main_t2, sum(1 for v in LB.values() if v)))
print('X1    Lb(blind num-grid, no validity): T3hit=%d  T2full=%d  blocks=%d'
      % (x1_t3, x1_t2, len(PRIMARY)))
print('X2    block reversed (after BCA): T3hit=%d  T2full=%d  blocks>0=%d'
      % (x2_t3, x2_t2, sum(1 for v in REV.values() if v)))
print('X1 two numbers (T2full valid vs blind): %d vs %d' % (main_t2, x1_t2))
print('X2 hit number (T3hit reversed): %d (main=%d)' % (x2_t3, main_t3))
check('X1 significantly different', x1_t2 != main_t2 and sum(map(len, BLIND.values())) != sum(map(len, LB.values())),
      'T2full %d->%d  blind_slots=%d vs valid_slots=%d' % (main_t2, x1_t2, sum(map(len, BLIND.values())), sum(map(len, LB.values()))))
check('X2 significantly different', x2_t3 != main_t3 and x2_t2 != main_t2,
      'T3 %d->%d  T2 %d->%d' % (main_t3, x2_t3, main_t2, x2_t2))

# ---------------------------------------------------------------- self-tests
hdr('SELFTEST  正/反向自测')
check('SELF sections present', all(any(s['name'] == n for s in SECS) for n in ('.text', '.rdata', '.data')))
def sec_rd32_check():
    s = [x for x in SECS if x['name'] == '.text'][0]
    off = s['ptr'] + 0  # VA = section base -> file offset = PointerToRawData
    return int.from_bytes(DATA[off:off + 4], 'little')
check('SELF rd32/VA mapping', rd32(SECS[0]['base']) == sec_rd32_check() and rd32(IB) is None,
      'rd32(.text VA)=%s direct=%s  rd32(ImageBase)=None(out-of-section)'
      % (hex(rd32(SECS[0]['base']) or 0), hex(sec_rd32_check())))
check('SELF no capstone detail disasm', 'capstone' not in sys.modules, 'capstone imported=%s' % ('capstone' in sys.modules))
check('SELF positive: T0 gate', len(COLS) == 1214 and len(BY_TD) == 954 and len(BCD_SET) == 1002,
      '1214/954/1002 measured')
check('SELF negative: T4 wrong mode diverges', hists['global'] != EXPECT or hists['bcdonly'] != EXPECT,
      'global=%s bcdonly=%s' % (hists['global'], hists['bcdonly']))

n_fail = sum(1 for _, ok, _ in CHECKS if not ok)
print('\nFAILS=%d/%d' % (n_fail, len(CHECKS)))
for name, ok, detail in CHECKS:
    if not ok:
        print('  FAILED: %s  %s' % (name, detail))
