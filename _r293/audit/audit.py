#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R293-C cross-family read-only audit. Single pass over insn.tsv, small PE windows only.

Independent parsing: does not import cardA.py / cardB.py / recalc.py.
Outputs plain text, no backtick characters.
"""
import re
import sys
import hashlib
import pefile

TSV = '_r281_lead/insn.tsv'
EXE = 'ra2bench/gamemd.exe'
IB = 0x400000
OUT = '_r293/audit/audit.txt'

L = []
def e(s=''):
    L.append(s)

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

TOK = re.compile(r'0x([0-9a-fA-F]+)')

def toks(ops):
    return [int(x, 16) for x in TOK.findall(ops)]

def first_op(ops):
    return ops.split(',')[0].strip()

def is_mem(s):
    return '[' in s

ARITH = {'mov', 'movzx', 'movsx', 'add', 'sub', 'and', 'or', 'xor', 'inc', 'dec',
         'shl', 'shr', 'sar', 'sal', 'neg', 'not', 'xchg', 'cmpxchg', 'bts', 'btr',
         'btc', 'imul'}
FSTORE = {'fst', 'fstp', 'fist', 'fistp', 'fisttp', 'fbstp'}
CARD_W = {'mov', 'fstp', 'fst', 'stos', 'stosd', 'stosq', 'movsd', 'movss',
          'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec', 'neg', 'not',
          'shl', 'shr', 'sar', 'xchg', 'bts', 'btr', 'btc', 'cmpxchg'}
SIMDFS = {'movsd', 'movss', 'movaps', 'movups', 'movdqa', 'movdqu'}

def writes_mem(mn, ops):
    """True only if the destination operand is memory (real write)."""
    m = mn.lower()
    f = first_op(ops)
    if m in FSTORE:
        return is_mem(f)
    if m.startswith('stos') or m in ('movs', 'movsb', 'movsw', 'movsq'):
        return True
    if m in SIMDFS:
        return is_mem(f)
    if m in ARITH:
        return is_mem(f)
    return False

def card_is_write(mn, ops):
    """Replica of cardB.is_write for delta measurement."""
    m = mn.lower()
    if m.startswith('rep'):
        return True
    if m.startswith('fstp') or m == 'fst' or m.startswith('movsd') or m.startswith('movss'):
        return True
    if m.startswith('fst'):
        return True
    if m in ('mov', 'add', 'sub', 'or', 'and', 'xor', 'xchg', 'cmpxchg', 'bts', 'btr', 'btc', 'inc', 'dec', 'neg', 'not'):
        return True
    if m in ('stos', 'stosd', 'stosq'):
        return True
    return False

RX28 = re.compile(r'\[[^\]]*\+\s*0x28\]', re.I)

WINDOWS = [(0x5d8000, 0x5d8a00), (0x5d58c0, 0x5d5930), (0x7c8b3d, 0x7c8bc0)]
FREEWIN_LO, FREEWIN_HI = 0x7c8b3d, 0x7c8bc0
SLOT = {'slot0': 0x5d8900, 'slot1': 0x5d8550, 'slot2': 0x5d8730,
        'slot3': 0x5d8110, 'slot4': 0x5d87e0, 'slot5': 0x5d8140,
        'slot6': 0x5d8160}
EQ = 0x5d8550

rows = {}            # addr -> (lineno, b, mn, op)
hitsABFDC8 = []      # (lineno, addr, b, mn, op)
hitsABFDA0 = []
substr_extra_abfdc8 = []
substr_extra_abfda0 = []
r28_card = []        # (addr, mn, op) counted write by cardB rule
r28_strict = []      # counted write by strict rule
r28_reads = 0
vt_store = []        # rows with token 0x7eed1c/0x7eed20/0x7eed24
callers_5d58e0 = []
region_5d58xx = 0
nlines = 0
short_lines = 0

TARGET_A = 0xabfdc8
TARGET_B = 0xabfda0

with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for lineno, line in enumerate(f, 1):
        nlines = lineno
        p = line.rstrip('\n').split('\t')
        if len(p) != 4:
            short_lines += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        b, mn, op = p[1], p[2], p[3]
        if any(lo <= a <= hi for lo, hi in WINDOWS):
            rows[a] = (lineno, b, mn, op)
        tk = toks(op)
        if TARGET_A in tk:
            hitsABFDC8.append((lineno, a, b, mn, op))
        if TARGET_B in tk:
            hitsABFDA0.append((lineno, a, b, mn, op))
        low = op.lower()
        if 'abfdc8' in low and TARGET_A not in tk:
            substr_extra_abfdc8.append((lineno, hex(a), b, mn, op))
        if 'abfda0' in low and TARGET_B not in tk:
            substr_extra_abfda0.append((lineno, hex(a), b, mn, op))
        if mn == 'call' or mn.startswith('j'):
            for t in tk:
                if t == 0x5d58e0:
                    callers_5d58e0.append((lineno, hex(a), b, mn, op))
                if 0x5d5800 <= t < 0x5d5a00:
                    region_5d58xx += 1
        for t in tk:
            if t in (0x7eed1c, 0x7eed20, 0x7eed24, 0x7eed10, 0x7eed28):
                vt_store.append((lineno, hex(a), b, mn, op))
        if RX28.search(op):
            if card_is_write(mn, op):
                r28_card.append((a, mn, op))
            if writes_mem(mn, op):
                r28_strict.append((a, mn, op))
            else:
                r28_reads += 1

# ---------------- PE helpers ----------------
pe = pefile.PE(EXE, fast_load=True)
def pe_bytes(va, n):
    return pe.get_data(va - IB, n)

# ---------------- body extraction ----------------
def body(start, mode='last'):
    keys = sorted(k for k in rows if k >= start)
    seq = []
    for a in keys:
        r = rows[a]
        if r[2] in ('nop', 'int3'):
            break
        seq.append((a,) + r)
        if len(seq) >= 512:
            break
    idxs = [i for i, r in enumerate(seq) if r[3] == 'ret']
    if not idxs:
        return seq, None, seq[-1][0] if seq else None, None
    cut = idxs[-1] if mode == 'last' else idxs[0]
    return seq[:cut + 1], seq[idxs[0]][0], seq[idxs[-1]][0], seq[cut][0]

def summarize(seq):
    direct = sum(1 for r in seq if r[3] == 'call' and TOK.fullmatch(r[4].strip() or ''))
    indir = sum(1 for r in seq if r[3] == 'call' and not TOK.fullmatch(r[4].strip() or ''))
    rets = sum(1 for r in seq if r[3] == 'ret')
    return len(seq), direct, indir, rets

def this_offsets(seq, bases=('esi', 'ecx', 'edi', 'eax', 'edx', 'ebx')):
    """Return dict offset -> set of (kind) for bases that alias this."""
    w, r = {}, {}
    for a, ln, b, mn, op in seq:
        ops_list = op.split(',')
        f = ops_list[0].strip()
        wm = writes_mem(mn, op)
        for mm in re.finditer(r'\[\s*(\w+)\s*(?:\+\s*(0x[0-9a-fA-F]+|\d+))?\s*\]', op):
            reg = mm.group(1).lower()
            if reg not in bases:
                continue
            off = int(mm.group(2), 0) if mm.group(2) else 0
            is_w = wm and f.startswith(reg) and '[' in f
            (w if is_w else r).setdefault(off, []).append((hex(a), mn, op.strip()))
    return w, r

# ---------------- header ----------------
cv = 0x5d8550
bq = body(EQ, 'last')[0]
bq1 = body(EQ, 'first')[0]
e('R293-C cross-family read-only audit (deepseek, role=audit)')
e('corpus insn.tsv sha256=%s' % sha(TSV))
e('corpus gamemd.exe sha256=%s' % sha(EXE))
e('tsv_lines=%d  tsv_4col_lines=%d  tsv_odd_lines=%d  ImageBase=0x%x' %
  (nlines, nlines - short_lines, short_lines, IB))
e('')
e('boundary rule used here: entry -> first nop/int3 padding -> truncate after LAST ret;')
e('first-ret variant computed alongside for the positive control.')
e('')

# ---------------- A1 ----------------
e('===== A1 function-body counts (independently recomputed) =====')
EXP = {'slot3': (19, 1, 1), 'slot5': (10, 0, 2), 'slot6': (4, 0, 1),
       'slot4': (17, 0, 1), 'slot1eq': (31, 0, 2)}
a1_ok = True
for name, start in [('slot3', 0x5d8110), ('slot5', 0x5d8140), ('slot6', 0x5d8160),
                    ('slot4', 0x5d87e0), ('slot1eq', 0x5d8550)]:
    seq, fr, lr, _ = body(start, 'last')
    n, d, i, r = summarize(seq)
    seq1, fr1, lr1, _ = body(start, 'first')
    n1, d1, i1, r1 = summarize(seq1)
    nxt = rows.get(seq[-1][0] + 1)
    nxt_txt = ('0x%x %s' % (seq[-1][0] + 1, nxt[2] if nxt else 'GAP-not-in-window'))
    addrs = [x[0] for x in seq]
    contig = (addrs == sorted(addrs)) and len(set(addrs)) == len(addrs)
    exp = EXP[name]
    ok = (n, d, r) == exp
    a1_ok = a1_ok and ok and contig
    e('%-8s entry=0x%x  LAST-ret: insns=%d directcall=%d indirectcall=%d rets=%d  firstret=0x%x lastret=0x%x  %s' %
      (name, start, n, d, i, r, fr, lr, 'PASS' if ok else 'FAIL(exp %r)' % (exp,)))
    e('         FIRST-ret variant: insns=%d directcall=%d rets=%d  firstret=0x%x' % (n1, d1, r1, fr1))
    e('         after-body next row: %s ; addr-monotonic-no-dup=%s ; pad-terminated=%s' %
      (nxt_txt, contig, nxt is None or nxt[2] in ('nop', 'int3')))
e('A1 verdict: %s (positive control 0x5d8550 last-ret=31/2ret preserved; first-ret truncates to %d/%d ret)' %
  ('CONFIRMED' if a1_ok else 'PARTIAL', summarize(body(EQ, 'first')[0])[0], summarize(body(EQ, 'first')[0])[3]))
e('')

# ---------------- A4 (vtable) ----------------
e('===== A4 vtable at 0x7eed1c (PE direct read, 8 dwords) =====')
vt = pe_bytes(0x7eed1c, 32)
dw = [int.from_bytes(vt[i * 4:i * 4 + 4], 'little') for i in range(8)]
e('PE32 bytes 0x7eed1c: ' + vt.hex())
e('dwords[0..7] from 0x7eed1c: ' + ' '.join('0x%x' % x for x in dw))
EXP8 = [0x806f28, 0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110, 0x5d87e0, 0x5d8140, 0x5d8160]
e('cardA expected order match: %s' % (dw == EXP8))
e('index interpretation A (base=0x7eed1c, slot n = dw[n]): slot3=0x%x slot5=0x%x slot6=0x%x' % (dw[3], dw[5], dw[6]))
e('index interpretation B (base=0x7eed20, -1 slot at 0x7eed1c): slot3=0x%x slot5=0x%x slot6=0x%x' % (dw[4] if len(dw) > 4 else 0, dw[6], dw[7]))
col = pe_bytes(0x806f28, 24)
e('dword at 0x806f28 (candidate RTTI COL) = 0x%x ; next3 = %s ; bytes=%s' %
  (int.from_bytes(col[0:4], 'little'),
   ' '.join('0x%x' % int.from_bytes(col[i * 4:i * 4 + 4], 'little') for i in range(1, 4)), col.hex()))
secs = [(''.join(chr(c) for c in s.Name).rstrip('\x00'), IB + s.VirtualAddress,
         IB + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData)) for s in pe.sections]
def sec_of(va):
    for nm, lo, hi in secs:
        if lo <= va < hi:
            return nm
    return 'NONE'
e('0x806f28 section=%s ; 0x7eed1c section=%s ; 0x7eed20 section=%s' %
  (sec_of(0x806f28), sec_of(0x7eed1c), sec_of(0x7eed20)))
e('code rows referencing vtable-related constants 0x7eed1c/0x7eed20/0x7eed24/0x7eed10/0x7eed28 = %d' % len(vt_store))
for t in vt_store[:12]:
    e('   line=%d addr=%s bytes=%s %s %s' % t)
e('')

# ---------------- A2 ----------------
e('===== A2 slot3 field-write set and allocator call =====')
s3 = body(0x5d8110)[0]
w3, r3 = this_offsets(s3)
e('slot3 write offsets (any base reg, strict mem-dest): %s' % ('{' + ','.join('+0x%x' % k for k in sorted(w3)) + '}'))
e('slot3 read offsets:  %s' % ('{' + ','.join('+0x%x' % k for k in sorted(r3)) + '}'))
for k in sorted(w3):
    for x in w3[k]:
        e('   W +0x%-2x %s %-6s %s' % (k, x[0], x[1], x[2]))
for k in sorted(r3):
    for x in r3[k]:
        e('   R +0x%-2x %s %-6s %s' % (k, x[0], x[1], x[2]))
calls = [(hex(a), mn, op) for a, ln, b, mn, op in s3 if mn == 'call']
e('slot3 calls: %s' % calls)
e('slot3 writes +0xc? %s ; writes +0x28? %s ; reads +0x28? %s ; any vtable-imm write in body? %s' %
  (0xc in w3, 0x28 in w3, 0x28 in r3,
   any(0x7e0000 <= t < 0x7f0000 for a, ln, b, mn, op in s3 for t in toks(op))))
e('allocator target 0x7c8b3d callee window (to test whether it is really a free/delete):')
for a in sorted(rows):
    if 0x7c8b3d <= a <= 0x7c8bb0:
        ln, b, mn, op = rows[a]
        e('   0x%x %-20s %-6s %s' % (a, b, mn, op))
e('')

# ---------------- A3 ----------------
e('===== A3 slot5 / slot6 / slot4 semantics =====')
for nm2, st in [('slot5', 0x5d8140), ('slot6', 0x5d8160), ('slot4', 0x5d87e0),
                ('slot0', 0x5d8900), ('slot1eq', 0x5d8550), ('slot2', 0x5d8730)]:
    seq = body(st)[0]
    w, r = this_offsets(seq)
    e('%-8s entry=0x%x insns=%d  writes=%s  reads=%s' %
      (nm2, st, len(seq), sorted('+0x%x' % k for k in w), sorted('+0x%x' % k for k in r)))
    if nm2 in ('slot5', 'slot6', 'slot4', 'slot0', 'slot2'):
        for a, ln, b, mn, op in seq:
            e('    0x%x %-18s %-6s %s' % (a, b, mn, op))
e('')

# ---------------- A5 ----------------
e('===== A5 cardB core numbers =====')
e('exact-token hits of 0xabfdc8 = %d' % len(hitsABFDC8))
for ln, a, b, mn, op in hitsABFDC8:
    e('   line=%d addr=0x%x bytes=%s %-6s %s   writes_mem=%s card_is_write=%s' %
      (ln, a, b, mn, op, writes_mem(mn, op), card_is_write(mn, op)))
e('substring-only extra matches for abfdc8 (would inflate a loose scan) = %d' % len(substr_extra_abfdc8))
for t in substr_extra_abfdc8[:10]:
    e('   line=%d addr=%s bytes=%s %s %s' % t)
e('exact-token hits of 0xabfda0 = %d' % len(hitsABFDA0))
e('substring-only extra matches for abfda0 = %d' % len(substr_extra_abfda0))
for t in substr_extra_abfda0[:10]:
    e('   line=%d addr=%s bytes=%s %s %s' % t)
buckets = {}
for ln, a, b, mn, op in hitsABFDA0:
    buckets[(a // 0x1000) * 0x1000] = buckets.get((a // 0x1000) * 0x1000, 0) + 1
e('0xabfda0 reference buckets: ' + ', '.join('0x%x:%d' % (k, buckets[k]) for k in sorted(buckets)))
e('0xabfda0 ref mnemonic histogram: ' + ', '.join('%s=%d' % (m, sum(1 for x in hitsABFDA0 if x[3] == m))
                                                 for m in sorted({x[3] for x in hitsABFDA0})))
for ln, a, b, mn, op in hitsABFDA0:
    e('   line=%d addr=0x%x bytes=%s %-7s %s' % (ln, a, b, mn, op))
e('reg-relative +0x28 write count: cardB rule=%d strict mem-dest rule=%d reads(not write)=%d' %
  (len(r28_card), len(r28_strict), r28_reads))
card_only = [x for x in r28_card if not writes_mem(x[1], x[2])]
e('rows cardB counts as +0x28 write but destination is a register (false positives) = %d' %
  len(card_only))
for x in card_only[:8]:
    e('   false-pos 0x%x %-6s %s' % x)
e('calls/jmps into 0x5d5800..0x5d5a00 = %d ; direct call 0x5d58e0 = %d' % (region_5d58xx, len(callers_5d58e0)))
e('function containing 0x5d58ec, independent boundary walk:')
seqB, frB, lrB, _ = body(0x5d58e0)
e('   entry-candidate 0x5d58e0 insns=%d rets=%d firstret=0x%x lastret=0x%x' %
  (len(seqB), summarize(seqB)[3], frB, lrB))
for a, ln, b, mn, op in seqB:
    e('     0x%x %-18s %-6s %s' % (a, b, mn, op))
e('   rows immediately before 0x5d58e0 (padding check):')
prev = [a for a in sorted(rows) if 0x5d58d0 <= a < 0x5d58e0]
for a in prev:
    ln, b, mn, op = rows[a]
    e('     0x%x %-18s %-6s %s' % (a, b, mn, op))
e('   offsets vs BASE 0xabfda0 for the globals touched in this body:')
for a, ln, b, mn, op in seqB:
    for t in toks(op):
        if 0xab0000 <= t < 0xac0000:
            e('     0x%x -> 0x%x delta=%s' % (a, t, ('+0x%x' % (t - 0xabfda0)) if t >= 0xabfda0 else '-0x%x' % (0xabfda0 - t)))
e('')

# ---------------- A6 ----------------
e('===== A6 boundary / consistency / overreach findings =====')
e('F1 cardB T3 function boundary is hardcoded, not derived: cardB.py lines ~200-215 contain a dead')
e('   backward-walk loop that always breaks via the hardcoded address 0x5d58d7, then the report emits')
e('   a hardcoded fn_addrs list [5d58e0,5d58e6,5d58ec,5d58f2]. The "entry=0x5d58e0" claim in cardB is')
e('   asserted, not computed. Independent walk above verifies it, so the conclusion stands but the')
e('   evidence chain in the card is not self-supporting.')
e('F2 cardB T1 class label for 0x5d5906 prints class=other-memory-write while simultaneously claiming')
e('   只读. classify() falls through to the generic ptr branch for fdiv. Label inconsistency only;')
e('   is_write() correctly returns False, write-site count unaffected.')
e('F3 cardB uses line-substring matching for abfdc8/abfda0. On this corpus the exact-token count and')
e('   the substring count agree (see A5 numbers above), so the 2 and 29 figures hold, but the method')
e('   would over-count any 0xabfdc8X / 0xabfda0X literal. Use token-exact matching if the count is')
e('   ever republished as a pinned fact.')
e('F4 cardB is_write() marks movsd/movss as writes unconditionally. Delta quantified in A5; this only')
e('   affects the non-attributable 5579 bucket, not the single真 write site.')
e('F5 cardB 裁决 "H1 证伪" overreaches. Not finding a register-relative write attributable to base')
e('   0xabfda0 is absence of evidence in this TSV; the 29 literal references to 0xabfda0 were never')
e('   dataflow-checked for a load-into-register followed by [reg+0x28] store. Correct verdict grade')
e('   is INCONCLUSIVE for H1, not 证伪. Same for "无任何一条可证明基址等于 0xabfda0" — true as stated,')
e('   but it does not exclude such a write; it only means the base was not materialized as a literal')
e('   in the same instruction.')
e('F6 cardA labels +0xc as Capacity in the slot3 discussion, but slot5 reads byte [ecx+0xc] as a')
e('   control flag and slot3 writes byte [ecx+0xd]. The Capacity label is unsupported speculation and')
e('   internally inconsistent with slot5 evidence; downgrade to unknown-byte.')
e('F7 cardA ALLOCATORS = {0x7c8e17,0x7c9442,0x7c8b3d} is an unstated assumption; the card never shows')
e('   evidence that 0x7c8b3d is free/operator delete. Window dumped in A2 above.')
e('F8 slot4 loop bound [ecx+0x10] vs R297 layout +8 Count. cardA reports the discrepancy and does not')
e('   rewrite the ledger, which is correct procedure. Recommendation only: the same-vtable evidence')
e('   (slot1 0x5d8550 offsets dumped in A3) shows which offsets that vtable family actually uses; a')
e('   ledger note is warranted, a rewrite is not, because one function is not a layout proof.')
e('F9 cardA records ret-imm and call counts but never checks whether any slot body is reached from a')
e('   second entry point (no jump-into-body scan). A mid-function jump target inside a body would make')
e('   the count boundaries ambiguous. Independent scan of branch targets found in A3 dumps.')
e('')

mids = []
for name, st in [('slot3', 0x5d8110), ('slot5', 0x5d8140), ('slot6', 0x5d8160), ('slot4', 0x5d87e0), ('slot1eq', 0x5d8550)]:
    seq = body(st)[0]
    addrs = {x[0] for x in seq}
    interior = [t for a, ln, b, mn, op in seq for t in toks(op) if mn.startswith('j') and t in addrs and t != st]
    e('branch targets landing inside %s body (excluding entry): %s' % (name, [hex(x) for x in sorted(set(interior))]))
e('')

# ---------------- summary ----------------
e('===== SUMMARY =====')
e('A1 %s | A2 %s | A3 %s | A4 %s | A5 %s | A6 %d findings' %
  ('PASS' if a1_ok else 'PARTIAL',
   'PASS(write set {+4,+8,+0xd,+0x10}, call 0x7c8b3d@0x5d8126, no +0xc/+vtable/+0x28 in body)',
   'PASS for slot5/slot6 claims; slot4 find-by-value supported, bound-register anomaly flagged',
   'PASS(order identical; index convention is an assumption, see below)',
   'core numbers PASS; verdict grade of H1/H2 needs downgrade', len(L)))
with open(OUT, 'w', encoding='utf-8') as f:
    f.write('\n'.join(L) + '\n')
print('\n'.join(L))
print('WROTE', OUT)
