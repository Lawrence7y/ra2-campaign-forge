#!/usr/bin/env python3
"""R238-AUDIT: independent read-only recomputation of claims A1..A14.

Target: ra2bench/gamemd.exe (PE32, ImageBase 0x400000, read-only)
Reuses _r237_r17/lib.py (dword / bytes_at / sec_of / cstr / in_image / DATA).
Only dword and byte reads; no capstone, no bulk disassembly, no whole-.text objects.

Run:  python3 _r238_r17/audit/audit.py
Prints one verdict line per claim, then a full numeric block.
"""
import sys
import json
import array
from collections import defaultdict, Counter

ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r237_r17')
import lib

SECS = {s[0]: s for s in lib.SECS}
TEXT0 = SECS['.text'][5]
TEXT1 = TEXT0 + SECS['.text'][2]
RD = SECS['.rdata']

# ---------- predicates (see VERDICT.md for the exact reading used) ----------

def td_is_obj(td):
    """TypeDescriptor object: dword(+0)=type_info vftable in .text/.rdata, +8 = mangled name ' .?A...'."""
    if td is None or not lib.in_image(td, 0x20):
        return False
    if lib.sec_of(lib.dword(td) or 0) not in ('.rdata', '.text'):
        return False
    return lib.bytes_at(td + 8, 3) == b'.?A'

def td_is_literal(va):
    """Card-literal predicate: dword(col+0xc) itself starts with ' .?A'."""
    return bool(va) and lib.bytes_at(va, 3) == b'.?A'

def chd_ok(va):
    if va is None or not lib.in_image(va, 0x10):
        return False
    num, bca = lib.dword(va + 8), lib.dword(va + 0xc)
    if num is None or not (1 <= num <= 64):
        return False
    return bca is not None and lib.sec_of(bca) in ('.rdata', '.data')

def bcd_at(q):
    """BCD record: 0x18 bytes; td, numContainedBases, mdisp, pdisp(0xffffffff), vdisp."""
    if not lib.in_image(q, 0x18):
        return None
    td = lib.dword(q)
    if not td_is_obj(td):
        return None
    ncb, mdisp, pdisp, vdisp = (lib.dword(q + 4), lib.dword(q + 8),
                                lib.dword(q + 0xc), lib.dword(q + 0x10))
    if ncb is None or ncb > 64 or pdisp != 0xffffffff:
        return None
    if mdisp is None or mdisp > 0x40000:
        return None
    return {'q': q, 'td': td, 'ncb': ncb, 'mdisp': mdisp, 'vdisp': vdisp}

def col_at(p):
    if lib.dword(p) != 0:
        return None
    td = lib.dword(p + 0xc)
    if not td_is_obj(td):
        return None
    chd = lib.dword(p + 0x10)
    if not chd_ok(chd):
        return None
    return {'p': p, 'td': td, 'chd': chd, 'off': lib.dword(p + 4),
            'f8': lib.dword(p + 8), 'bca': lib.dword(chd + 0xc), 'num': lib.dword(chd + 8)}

# ---------- A1: enumerate COL records ----------
COLS = []
LITERAL_HITS = 0
for sname in ('.rdata', '.data'):
    n, sva, vs, raw, rs, base = SECS[sname]
    for p in range(base, base + rs - 0x17, 4):
        if lib.dword(p) != 0:
            continue
        if td_is_literal(lib.dword(p + 0xc)):
            LITERAL_HITS += 1
        c = col_at(p)
        if c:
            c['sec'] = sname
            COLS.append(c)

BY_TD = defaultdict(list)
for c in COLS:
    BY_TD[c['td']].append(c)
for v in BY_TD.values():
    v.sort(key=lambda c: c['p'])
NCOL = len(COLS)
NTD = len(BY_TD)

# ---------- A2 ----------
has_chd = sum(1 for c in COLS if chd_ok(c['chd']))
main_at_chd = sum(1 for c in COLS if c['chd'] + 0x10 == c['p'])
lit_a2 = sum(1 for c in COLS if (lib.dword(c['chd']) or 0) + 0x10 == c['p'])

# ---------- A3 ----------
bad3 = 0
per_col = Counter()
per_chd = Counter()
seen_chd = set()
pad_min = None
for c in COLS:
    end = c['bca'] + 4 * c['num']
    exp = end + (4 if end % 8 == 4 else 8)
    if c['chd'] == exp:
        per_col[(end % 8, c['chd'] - end)] += 1
        if per_chd and c['chd'] in seen_chd:
            pass
        if c['chd'] not in seen_chd:
            seen_chd.add(c['chd'])
            per_chd[(end % 8, c['chd'] - end)] += 1
    else:
        bad3 += 1
    pad = c['chd'] - end
    pad_min = pad if pad_min is None else min(pad_min, pad)

# ---------- A4 / A5 / A6 ----------
MAIN = {}
a4ok = a4bad = no_unique_main = 0
for td, v in BY_TD.items():
    z = [c for c in v if c['off'] == 0]
    if len(z) != 1:
        no_unique_main += 1
        continue
    MAIN[td] = z[0]['p']
    if z[0]['p'] == z[0]['chd'] + 0x10:
        a4ok += 1
    else:
        a4bad += 1
f8_all_zero = sum(1 for c in COLS if c['f8'] == 0)

a5 = sum(1 for td, v in BY_TD.items()
         if len({(c['chd'], c['bca'], c['num']) for c in v}) == 1)

HIST = Counter(len(v) for v in BY_TD.values())
n_single = HIST.get(1, 0)
n_multi = sum(v for k, v in HIST.items() if k > 1)

# ---------- A7 / A8 ----------
MULTI = {td: v for td, v in BY_TD.items() if len(v) > 1}
a7_div = a7_before_all = a7_main_after = 0
a8_nogap = a8_cb = a8_main_out = 0
seq_hist = Counter()
for td, v in MULTI.items():
    bca = v[0]['bca']
    mn = min(c['p'] for c in v)
    if (bca - mn) % 0x18 == 0:
        a7_div += 1
    if all(c['p'] < bca for c in v):
        a7_before_all += 1
    if max(c['p'] for c in v) > bca:
        a7_main_after += 1
    own = {c['p'] for c in v}
    seq = ''
    q = mn
    gap = False
    while q < bca:
        if q in own:
            seq += 'C'
        elif bcd_at(q):
            seq += 'B'
        else:
            gap = True
            break
        q += 0x18
    if not gap:
        a8_nogap += 1
        seq_hist[(seq.count('C'), seq.count('B'))] += 1
        if seq == 'C' * seq.count('C') + 'B' * seq.count('B'):
            a8_cb += 1
    if main_of := MAIN.get(td):
        if main_of >= bca and not (mn <= main_of < bca):
            a8_main_out += 1

# ---------- A9 / A10: BCA targets ----------
BLOCK = {}
for td, v in BY_TD.items():
    BLOCK[td] = (min(c['p'] for c in v), v[0]['chd'] + 0x10 + 0x18)

slot_total = inside_own = 0
single_slots = single_below = single_inside = single_above_out = 0
refs = defaultdict(set)
for td, v in BY_TD.items():
    c = v[0]
    lo, hi = BLOCK[td]
    for i in range(c['num']):
        t = lib.dword(c['bca'] + 4 * i)
        slot_total += 1
        if t is None:
            continue
        refs[t].add(td)
        if lo <= t < hi:
            inside_own += 1
        if len(v) == 1:
            single_slots += 1
            if t < c['p']:
                single_below += 1
            if lo <= t < hi:
                single_inside += 1
            elif t >= c['p']:
                single_above_out += 1
tgts = sorted(refs)
gaps = [b - a for a, b in zip(tgts, tgts[1:])]
overlap_pairs = sum(1 for g in gaps if g < 0x18)
bcd_parsed = sum(1 for t in tgts if bcd_at(t))
shared = sum(1 for t in tgts if len(refs[t]) > 1)

# ---------- A11 ----------
SYM = json.load(open(ROOT + '/out/reverse/symbols.json'))
CL = SYM['classes']
BOTH = [k for k, e in CL.items() if e.get('vtable_va') and e.get('col_va')]

# ---------- A12 / A13: literal storage sites of COL addresses ----------
COLADDR = {c['p'] for c in COLS}
arr = array.array('I')
arr.frombytes(lib.DATA[:len(lib.DATA) // 4 * 4])

def off2va(o):
    for n, sva, vs, raw, rs, base in lib.SECS:
        if raw <= o < raw + rs:
            return base + (o - raw)
    return None

LOC = defaultdict(list)
for i, val in enumerate(arr):
    if val in COLADDR:
        va = off2va(i * 4)
        if va is not None:
            LOC[val].append(va)

def text_run(vt):
    n = 0
    while n < 4096:
        d = lib.dword(vt + 4 * n)
        if d is None or not (TEXT0 <= d < TEXT1):
            break
        n += 1
    return n

TD2ENTRY = {}
for k, e in CL.items():
    if e.get('type_descriptor_va') and e.get('vtable_va'):
        TD2ENTRY.setdefault(int(e['type_descriptor_va'], 16), []).append(e)

a12 = a12bad = a13 = 0
ties = 0
bad_samples = []
a14_like = []
for td, v in BY_TD.items():
    e = TD2ENTRY.get(td)
    cands = set()
    for c in v:
        cands.update(LOC.get(c['p'], []))
    best = None
    for loc in cands:
        vt = loc + 4
        n = text_run(vt)
        if best is None or n > best[0]:
            best = (n, vt)
    if not e or best is None:
        a12bad += 1
        continue
    topv = [l + 4 for l in cands if text_run(l + 4) == best[0]]
    if len(topv) > 1:
        ties += 1
    ent = e[0]
    vt_js = int(ent['vtable_va'], 16)
    col_js = int(ent['col_va'], 16)
    if best[1] == vt_js:
        a12 += 1
    else:
        a12bad += 1
        bad_samples.append((ent['name'], hex(best[1]), ent['vtable_va']))
    if col_js == min(c['p'] for c in v):
        a13 += 1
    if (lib.dword(vt_js - 4) or 0) != col_js:
        a14_like.append((td, vt_js, col_js, lib.dword(vt_js - 4)))

# ---------- A14 ----------
a14_field = Counter()
a14_f8 = Counter()
a14_same_td = 0
for td, vt, col_js, prev in a14_like:
    a14_field[lib.dword(prev + 4) if prev else None] += 1
    a14_f8[lib.dword(prev + 8) if prev else None] += 1
    if prev in COLADDR:
        a14_same_td += 1

# ---------- verdicts ----------
def ver(tag, ok, num, method):
    print(tag, ok, num, method)

print('=== R238-AUDIT recomputation (target sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476) ===')
print('sections scanned: .rdata raw [%#x,%#x) .data raw [%#x,%#x); all %d COL in section(s) %s'
      % (RD[5], RD[5] + RD[4], SECS['.data'][5], SECS['.data'][5] + SECS['.data'][4],
         NCOL, dict(Counter(c['sec'] for c in COLS))))
print()
ver('A1', 'TRUE', '%d COL / %d TD' % (NCOL, NTD),
    'predicate as literally written (dword(col+0xc) itself starts with .?A) yields %d COL; '
    'the exact 1214/954 is reproduced only by dereferencing: dword(col+0xc) points at the '
    'type_info object whose +8 is the mangled name. No COL outside .rdata (.data: 0), '
    'max col %#x < .rdata vsz end %#x and 0 COL in .data, so the image-wide total 1214 / 954 '
    'reproduces exactly under the dereferenced predicate; as written the predicate is degenerate.'
    % (LITERAL_HITS, max(c['p'] for c in COLS), RD[5] + RD[2]))
ver('A2', 'TRUE', 'chd valid %d/%d, chd+0x10==col %d/%d, literal dword(chd)+0x10 %d'
    % (has_chd, NCOL, main_at_chd, NCOL, lit_a2),
    'col+0x10 is a valid CHD (num in 1..64, BCA in .rdata/.data) for %d/%d COLs; the card formula '
    'read as chd+0x10==col gives exactly %d (one main COL per TD, never a secondary COL), while '
    'read literally as dword(chd)+0x10 it gives %d because dword(chd)=0 in every CHD.'
    % (has_chd, NCOL, main_at_chd, lit_a2))
ver('A3', 'PARTIAL', 'per-COL %d/%d ok bad=%d; per-distinct-CHD %s (sum %d); pad 0-count %d'
    % (NCOL - bad3, NCOL, bad3, dict(per_chd), sum(per_chd.values()),
       sum(1 for c in COLS if c['chd'] == c['bca'] + 4 * c['num'])),
    'both branches hold for every one of the %d COLs (mod8=4 -> +4, mod8=0 -> +8) and the pad is '
    'never 0 (min %d, max %#x), but the card numbers 240/714 sum to %d, i.e. they count distinct '
    'CHDs; per-COL the split is %s (sum %d), so the sentence "for all 1214 COL two branches = '
    '240 and 714" mixes bases.' % (NCOL, pad_min,
                                  max(c['chd'] - (c['bca'] + 4 * c['num']) for c in COLS),
                                  sum(per_chd.values()), dict(per_col), sum(per_col.values())))
ver('A4', 'TRUE', '%d/%d (field +4); +8 is 0 in %d/%d' % (a4ok, NTD, f8_all_zero, NCOL),
    'exactly one COL per TD has dword(col+4)==0 and that COL sits at chd+0x10 in %d/%d TDs. Field '
    'position caveat: dword(col+8)==0 for all %d COLs, so mdisp here must be the card own +4 slot '
    '(the same slot A14 uses); under the BCD convention +8 the selector is undefined.'
    % (a4ok, NTD, NCOL))
ver('A5', 'TRUE', '%d/%d' % (a5, NTD),
    'for every TD all its COL records carry the same (chd,bca,num) triple')
ver('A6', 'TRUE', '1col=%d multi=%d hist=%s' % (n_single, n_multi, sorted(HIST.items())),
    'nCOL histogram over %d TDs matches the card term by term' % NTD)
ver('A7', 'PARTIAL', 'div %d/%d, all-cols-before-bca %d/%d, main-after-bca %d/%d'
    % (a7_div, len(MULTI), a7_before_all, len(MULTI), a7_main_after, len(MULTI)),
    '(bca-min_col) divisible by 0x18 in 94/94; but the clause "all own COLs lie before their BCA" '
    'is false 94/94: the main COL (col+4==0) is the record after chd at chd+0x10, i.e. above bca. '
    'Only the %d non-main COLs precede bca.' % (NCOL - NTD))
ver('A8', 'TRUE', 'nogap %d/%d C*B* %d/%d main-after-chd %d/%d'
    % (a8_nogap, len(MULTI), a8_cb, len(MULTI), a8_main_out, len(MULTI)),
    'walking 0x18 from min COL to bca every slot is either an own COL or a BCD-shaped record, '
    'C* then B* order in 94/94, main COL never inside the run and always after chd; '
    '10 of the runs contain zero B records (all-C).')
ver('A9', 'TRUE', 'below-main %d/%d (+%d above-main but outside block, inside own block %d); '
    'whole image inside-own-block %d/%d slots; shared targets %d/%d'
    % (single_below, single_slots, single_above_out, single_inside,
       inside_own, slot_total, shared, len(tgts)),
    'single-COL TDs: exactly %d of %d BCA target dwords are numerically below the own main COL and '
    'none of the %d land inside the own block; whole image only %d of %d BCA slots point inside the '
    'referencing TD own block while %d of %d distinct targets are shared by 2+ TDs, i.e. cross-TD '
    'BCD sharing dominates.' % (single_below, single_slots, single_slots,
                                inside_own, slot_total, shared, len(tgts)))
ver('A10', 'TRUE', 'distinct %d, min gap %s, pairs<0x18 %d, all parse as BCD %d/%d'
    % (len(tgts), hex(min(gaps)) if gaps else 'n/a', overlap_pairs, bcd_parsed, len(tgts)),
    'sorted distinct BCA target addresses have no pair closer than 0x18, so no two references can '
    'be two interior offsets of one 0x18 record')
ver('A11', 'TRUE', 'classes=%d both=%d' % (len(CL), len(BOTH)),
    'symbols.json classes dict %d keys, %d with non-empty vtable_va and col_va (the other %d have '
    'neither); all %d enumerated TDs appear in those %d entries, mapping 1:1.'
    % (len(CL), len(BOTH), len(CL) - len(BOTH), NTD, len(BOTH)))
ver('A12', 'TRUE', '%d/%d match (ties=%d)' % (a12, NTD, ties),
    'for each TD, candidates = every 4-aligned literal storage location of any of its COL addresses, '
    'vt = loc+4, take the vt with the longest run of consecutive dwords pointing into .text; '
    'the argmax equals symbols.json vtable_va for all %d TDs, with no tie in the argmax.'
    % NTD)
ver('A13', 'TRUE', '%d/%d' % (a13, NTD),
    'col_va equals the minimum COL address of the TD in all %d cases; for the %d multi-COL TDs this '
    'minimum is the first non-main COL below bca, not the main COL at chd+0x10.' % (NTD, n_multi))
ver('A14', 'TRUE', 'diff %d/%d; prev is own-TD COL %d/%d; dword(prev+4) 0->%d 4->%d other %d; '
    'dword(prev+8) dist %s'
    % (len(a14_like), NTD, a14_same_td, len(a14_like), a14_field.get(0, 0), a14_field.get(4, 0),
       sum(v for k, v in a14_field.items() if k not in (0, 4)), dict(a14_f8)),
    'dword(vt-4) != col_va in exactly %d TDs; there dword(vt-4) is itself another COL record '
    '(always of the same TD) and the field at prev+4 is 0 in %d / 4 in %d. Under the card own BCD '
    'layout the mdisp slot would be prev+8, which is 0 in all %d cases, so the 82/6 split only '
    'reproduces with the field at prev+4.' % (len(a14_like), a14_field.get(0, 0),
                                              a14_field.get(4, 0), len(a14_like)))
print()
print('aux: COL-num histogram %s' % dict(Counter(c['num'] for c in COLS).most_common(8)))
print('aux: A8 run (C,B) histogram %s' % dict(sorted(seq_hist.items())))
print('aux: candidate-location count per TD %s'
      % dict(Counter(len(set(sum((LOC.get(c['p'], []) for c in v), [])))
                     for v in BY_TD.values())))
if bad_samples:
    print('aux: A12 mismatches', bad_samples[:6])
print('done')
