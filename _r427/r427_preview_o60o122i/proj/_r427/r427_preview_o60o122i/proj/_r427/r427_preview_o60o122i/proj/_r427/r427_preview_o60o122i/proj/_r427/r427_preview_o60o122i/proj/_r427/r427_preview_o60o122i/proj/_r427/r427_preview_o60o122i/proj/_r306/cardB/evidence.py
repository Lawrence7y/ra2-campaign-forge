#!/usr/bin/env python3
# R306 CARD B: paired-cursor relationship of globals 0xb78b8c and 0xb78b90.
# One streamed pass over insn.tsv (hash computed on the same raw bytes),
# then two passes over the collected decoded rows only, plus small PE slice reads.
# No process launch, no capstone detail, no full-text object list.
import os
import re
import sys
import hashlib
import struct
import bisect

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r306/cardB')
RESULT = os.path.join(OUTDIR, 'result.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')
IMAGE_BASE = 0x400000
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706
CTX_LO, CTX_HI = 0x7cf000, 0x7d0600
WINDOW1 = (0x7cfaf0, 0x7cfc20)
WINDOW2 = (0x7cfde0, 0x7cfe20)
HL = (0x7cfb03, 0x7cfb63, 0x7cfb6a, 0x7cfdf5, 0x7cfdfb, 0x7cfe00, 0x7cfe08)
WATCH = {0xb78b8c: 'G_8c', 0xb78b90: 'G_90'}
DEC = {'12028812': 0xb78b8c, '12028816': 0xb78b90}
NEG = {0xb78b8d: 'NEG_b78b8d'}
TOKEN = re.compile(r'0x[0-9a-fA-F]+|\d+')
WRITE_MN = set(('mov', 'movzx', 'movsx', 'and', 'or', 'xor', 'add', 'sub',
                'inc', 'dec', 'not', 'neg', 'adc', 'sbb', 'shl', 'shr',
                'sar', 'rol', 'ror', 'imul', 'xchg', 'pop', 'lea'))
POS = [(0x7cfb03, 'a3908bb700'), (0x7cfb63, 'a18c8bb700'),
       (0x7cfdf5, '3b1d908bb700')]

L = []
def emit(s=''):
    L.append(str(s))
    print(s)

def sha256_file(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

# ------------------------------------------------------------------ PE setup
with open(PE, 'rb') as f:
    pe_hdr = f.read(0x40)
if pe_hdr[:2] != b'MZ':
    raise SystemExit('PE: missing MZ')
e_lfanew = struct.unpack_from('<I', pe_hdr, 0x3c)[0]
with open(PE, 'rb') as f:
    f.seek(e_lfanew)
    pe_tail = f.read(0x200)
if pe_tail[:4] != b'PE\0\0':
    raise SystemExit('PE: missing PE signature')
coff = 4
nsec = struct.unpack_from('<H', pe_tail, coff + 2)[0]
optsz = struct.unpack_from('<H', pe_tail, coff + 16)[0]
secoff = coff + 20 + optsz
with open(PE, 'rb') as f:
    f.seek(e_lfanew + secoff)
    sect = f.read(40 * nsec)
SECS = []
for i in range(nsec):
    o = 40 * i
    name = sect[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vsz, va, rawsz, rawptr = struct.unpack_from('<IIII', sect, o + 8)
    SECS.append((name, IMAGE_BASE + va, vsz, rawptr, rawsz))

_pef = open(PE, 'rb')
def sec_of(va):
    for nm, va0, vsz, raw, rawsz in SECS:
        if va0 <= va < va0 + max(vsz, rawsz):
            return nm
    return None

def va_bytes(va, n):
    if n > 256:
        raise ValueError('PE read too large')
    for nm, va0, vsz, raw, rawsz in SECS:
        if va0 <= va < va0 + max(vsz, rawsz):
            off = raw + (va - va0)
            if off < raw or off + n > raw + rawsz:
                return b''
            _pef.seek(off)
            return _pef.read(n)
    return b''

def around(va, before, after):
    if before + after > 256:
        raise ValueError('PE read too large')
    if va - before < SECS[0][1]:
        before = va - SECS[0][1]
    return va_bytes(va - before, before + after)

# ------------------------------------------- ONE streamed pass over insn.tsv
hits = {lab: [] for lab in WATCH.values()}
dec_hits = {k: 0 for k in DEC}
neg_hits = {lab: [] for lab in NEG.values()}
ctx = {}
h = hashlib.sha256()
row_count = 0
with open(TSV, 'rb') as f:
    for raw in f:
        h.update(raw)
        row_count += 1
        p = raw.rstrip(b'\r\n').split(b'\t', 3)
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        bs = p[1].decode('ascii', 'replace')
        mn = p[2].decode('ascii', 'replace')
        ops = p[3].decode('utf-8', 'replace')
        if CTX_LO <= a <= CTX_HI:
            ctx[a] = (bs, mn, ops)
        for t in TOKEN.findall(ops):
            tl = t.lower()
            if tl.startswith('0x'):
                v = int(tl, 16)
                if v in WATCH:
                    hits[WATCH[v]].append((a, bs, mn, ops))
                if v in NEG:
                    neg_hits[NEG[v]].append((a, bs, mn, ops))
            elif tl in DEC:
                dec_hits[tl] += 1
tsv_sha = h.hexdigest()
pe_sha = sha256_file(PE)
identity_ok = (tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE and
               row_count == EXPECT_ROWS)

def role(mn, ops):
    first = ops.split(',', 1)[0]
    if '[' in first and ']' in first and mn.lower() in WRITE_MN:
        return 'W'
    return 'R'

# -------------------------- PASS 1 and PASS 2 over collected decoded rows only
addrs = sorted(ctx)
rets = [a for a in addrs if ctx[a][1].lower().startswith('ret')]

def interval_of(a):
    i = bisect.bisect_left(rets, a)
    lo = rets[i - 1] if i > 0 else CTX_LO - 1
    hi = rets[i] if i < len(rets) else CTX_HI + 1
    return (lo, hi)

intervals = {}
for lab, rows in hits.items():
    for a, bs, mn, ops in rows:
        intervals.setdefault(interval_of(a), []).append((a, lab, bs, mn, ops))
for k in intervals:
    intervals[k].sort()

# ------------------------------------------------------------------- report
emit('R306 CARD B -- PAIRED-CURSOR RELATIONSHIP OF 0xb78b8c AND 0xb78b90')
emit('TSV sha256=' + tsv_sha + ' rows=' + str(row_count))
emit('PE sha256=' + pe_sha + ' ImageBase=0x%x' % IMAGE_BASE)
emit('input identity ok=' + str(identity_ok))
emit('decoded context window=[0x%x,0x%x] rows=%d ret boundaries=%d' %
     (CTX_LO, CTX_HI, len(ctx), len(rets)))
emit('ret boundaries in window: ' + ' '.join('%06x' % x for x in rets))
emit()

emit('=== 1. WHOLE-TSV EXACT OPERAND-TOKEN CENSUS (one streamed pass) ===')
emit('token match: 0x[0-9a-f]+ parsed as integer; exact value only; decimal equivalents accepted')
all_hits = []
for lab in ('G_8c', 'G_90'):
    rows = hits[lab]
    all_hits.extend(rows)
    w = sum(1 for x in rows if role(x[2], x[3]) == 'W')
    r = len(rows) - w
    emit('%s (%s): total=%d W=%d R=%d' %
         (lab, '0xb78b8c' if lab == 'G_8c' else '0xb78b90', len(rows), w, r))
    for a, bs, mn, ops in rows:
        emit('  %06x  %-22s %-6s %-38s %s' %
             (a, bs, mn, ops, role(mn, ops)))
emit('-- decimal equivalents --')
for k in sorted(DEC):
    emit('  decimal token %s (== 0x%x): operand occurrences=%d' %
         (k, DEC[k], dec_hits[k]))
emit('-- negative control --')
for lab, rows in neg_hits.items():
    emit('  %s (0xb78b8d) operand-token hits=%d %s' %
         (lab, len(rows), 'PASS' if len(rows) == 0 else 'FAIL'))
emit('census totals: G_8c=%d G_90=%d all=%d' %
     (len(hits['G_8c']), len(hits['G_90']), len(all_hits)))
emit()

emit('=== 2. RET-DELIMITED INTERVAL GROUPING (two passes over collected rows) ===')
emit('pass 1: sorted %d decoded rows and found %d ret sites' % (len(addrs), len(rets)))
emit('pass 2: assigned each of %d hits to (prev_ret, next_ret]' % len(all_hits))
for (lo, hi), items in sorted(intervals.items()):
    globs = set(x[1] for x in items)
    emit('interval [0x%06x, 0x%06x] hits=%d G_8c=%d G_90=%d both_globals=%s' %
         (lo + 1, hi, len(items),
          sum(1 for x in items if x[1] == 'G_8c'),
          sum(1 for x in items if x[1] == 'G_90'),
          'YES' if globs == set(('G_8c', 'G_90')) else 'NO'))
    for a, lab, bs, mn, ops in items:
        emit('    %06x %-6s %-22s %-6s %-38s %s' %
             (a, lab, bs, mn, ops, role(mn, ops)))
emit()

emit('=== 3. FULL DECODED WINDOWS AND HIGHLIGHTS ===')
for lo, hi in (WINDOW1, WINDOW2):
    emit('-- window [0x%x, 0x%x] --' % (lo, hi))
    for a in addrs:
        if lo <= a <= hi:
            bs, mn, ops = ctx[a]
            emit('  %06x  %-22s %-6s %-38s %s' %
                 (a, bs, mn, ops, '<<< HIGHLIGHT' if a in HL else ''))
emit('-- highlight anchor rows --')
for a in HL:
    if a in ctx:
        emit('  %06x : %06x  %-22s %-6s %s <<< HIGHLIGHT' %
             (a, a, ctx[a][0], ctx[a][1], ctx[a][2]))
    else:
        emit('  %06x : NOT DECODED' % a)
emit('-- data-flow summary --')
emit('  In the function ending at ret 0x7cfb12, 0x7cfb00 loads the first stack argument')
emit('  mov eax, dword ptr [ebp+8]; 0x7cfb03 stores that parameter snapshot into [0xb78b90];')
emit('  0x7cfb08 stores the other saved local esi into [0xb78b88]; then leave/ret at 0x7cfb11/0x7cfb12.')
emit('  In the function beginning at 0x7cfb13, 0x7cfb63 loads [0xb78b8c] as the start cursor,')
emit('  ebx is advanced by 0x14 strides, 0x7cfc08 writes the updated cursor back to [0xb78b8c].')
emit('  Near exit 0x7cfdf5 compares ebx with [0xb78b90] and 0x7cfe00 compares ecx=[ebp-4] with')
emit('  [0xb78b88]; only when both match does 0x7cfe08 clear [0xb78b90] to zero.')
iw, ir, ic = interval_of(0x7cfb03), interval_of(0x7cfb63), interval_of(0x7cfdf5)
emit('  ret-delimited intervals: write@7cfb03=(0x%06x,0x%06x] read@7cfb63=(0x%06x,0x%06x] cmp@7cfdf5=(0x%06x,0x%06x]' %
     (iw[0], iw[1], ir[0], ir[1], ic[0], ic[1]))
emit()

emit('=== 4. PE SLICE READS (each read at most 256 bytes) ===')
emit('-- 64-byte windows (32 before + 32 after) around every direct-hit address --')
for a, bs, mn, ops in sorted(all_hits, key=lambda x: x[0]):
    b = around(a, 32, 32)
    emit('  %06x [%s] len=%d %s' % (a, sec_of(a) or '?', len(b), b.hex()))
emit('-- 256-byte windows (128 before + 128 after) around required anchors --')
for a in (0x7cfb13, 0x7cfb63, 0x7cfdf5, 0x7cfe08):
    b = around(a, 128, 128)
    emit('  %06x [%s] len=%d %s' % (a, sec_of(a) or '?', len(b), b.hex()))
emit('-- positive byte controls (PE prefix, TSV bytes, decoded row) --')
for a, want in POS:
    got = va_bytes(a, len(want) // 2).hex()
    tsvb = ctx[a][0] if a in ctx else '(not decoded)'
    emit('  %06x want=%s PE=%s TSV=%s PE_PASS=%s TSV_PASS=%s row=%s' %
         (a, want, got, tsvb, str(got == want),
          str(tsvb.lower().startswith(want)),
          ('%s %s %s' % (ctx[a][0], ctx[a][1], ctx[a][2])) if a in ctx else '-'))
emit()

emit('=== 5. VERDICT, CONTROLS AND COMPACT TABLE ===')
same = (iw == ir == ic)
same_walk = (ir == ic)
verdict = 'H1' if same_walk else 'H2'
if same:
    reason = ('the parameter write at 0x7cfb03, the 0xb78b8c start read at 0x7cfb63 and the '
              '0xb78b90 exit compare at 0x7cfdf5 share one ret-delimited interval')
elif same_walk:
    reason = ('the 0x7cfb13 walk reads 0xb78b8c at 0x7cfb63 and compares its cursor ebx with '
              '0xb78b90 at 0x7cfdf5 inside the same ret-delimited interval (0x7cfb12,0x7cfe1b], '
              'with matching PE bytes; the 0x7cfb03 parameter write is in the preceding function')
else:
    reason = ('the 0xb78b8c start read at 0x7cfb63 and the 0xb78b90 exit compare at 0x7cfdf5 '
              'are in different ret-delimited intervals, so 0xb78b90 is an unrelated snapshot')
emit('strict_all_three_same_interval=' + str(same) +
     ' (write@7cfb03, read@7cfb63, cmp@7cfdf5 all in one interval)')
emit('walk_pair_same_interval=' + str(same_walk) +
     ' (read@7cfb63 and cmp@7cfdf5 in one interval inside the 0x7cfb13 function)')
emit('VERDICT: ' + verdict)
emit('one-line reason: ' + reason)
emit('compact table:')
emit('  interval                    G_8c  G_90  both  boundary evidence')
for (lo, hi), items in sorted(intervals.items()):
    c8 = sum(1 for x in items if x[1] == 'G_8c')
    c9 = sum(1 for x in items if x[1] == 'G_90')
    ev = []
    if any(x[0] == 0x7cfb03 for x in items):
        ev.append('param-write@7cfb03')
    if any(x[0] == 0x7cfb63 for x in items):
        ev.append('start-read@7cfb63')
    if any(x[0] == 0x7cfdf5 for x in items):
        ev.append('exit-cmp@7cfdf5')
    if any(x[0] == 0x7cfe08 for x in items):
        ev.append('clear@7cfe08')
    emit('  [0x%06x,0x%06x]  %4d  %4d  %-4s  %s' %
         (lo + 1, hi, c8, c9, 'YES' if c8 and c9 else 'NO',
          ','.join(ev) if ev else '-'))
emit('positive controls: ' + '; '.join(
    '%06x %s %s' % (a, w, 'PASS' if va_bytes(a, len(w) // 2).hex() == w else 'FAIL')
    for a, w in POS))
emit('negative control: fake global 0xb78b8d operand-token hits=%d %s' %
     (len(neg_hits['NEG_b78b8d']),
      'PASS' if len(neg_hits['NEG_b78b8d']) == 0 else 'FAIL'))
emit('identity controls: TSV sha=%s PE sha=%s rows=%d %s' %
     (tsv_sha, pe_sha, row_count, 'PASS' if identity_ok else 'FAIL'))
emit()

emit('=== 6. FINAL HASHES ===')
emit('TSV sha256: ' + tsv_sha)
emit('PE sha256: ' + pe_sha)
emit('TSV row count: ' + str(row_count))

os.makedirs(OUTDIR, exist_ok=True)
text = '\n'.join(L) + '\n'
with open(RESULT, 'w', newline='\n', encoding='utf-8') as f:
    f.write(text)
res_sha = hashlib.sha256(text.encode('utf-8')).hexdigest()
print('result.txt sha256: ' + res_sha)

summary = '\n'.join([
    'R306 CARD B SUMMARY',
    '',
    'VERDICT: ' + verdict,
    reason,
    '',
    'write@7cfb03 interval=(0x%06x,0x%06x]' % iw,
    'read@7cfb63 interval=(0x%06x,0x%06x]' % ir,
    'cmp@7cfdf5 interval=(0x%06x,0x%06x]' % ic,
    'all three in one ret-delimited interval: ' + str(same),
    'start-read and exit-cmp in one 0x7cfb13 interval: ' + str(same_walk),
    '',
    'census: 0xb78b8c total=%d W=%d R=%d ; 0xb78b90 total=%d W=%d R=%d' % (
        len(hits['G_8c']),
        sum(1 for x in hits['G_8c'] if role(x[2], x[3]) == 'W'),
        sum(1 for x in hits['G_8c'] if role(x[2], x[3]) == 'R'),
        len(hits['G_90']),
        sum(1 for x in hits['G_90'] if role(x[2], x[3]) == 'W'),
        sum(1 for x in hits['G_90'] if role(x[2], x[3]) == 'R')),
    'positive controls: ' + '; '.join(
        '%06x %s %s' % (a, w, 'PASS' if va_bytes(a, len(w) // 2).hex() == w else 'FAIL')
        for a, w in POS),
    'negative control 0xb78b8d: hits=%d %s' % (
        len(neg_hits['NEG_b78b8d']),
        'PASS' if len(neg_hits['NEG_b78b8d']) == 0 else 'FAIL'),
    '',
    'TSV sha256: ' + tsv_sha,
    'PE sha256: ' + pe_sha,
    'TSV row count: ' + str(row_count),
    'result.txt sha256: ' + res_sha,
    '',
]) + '\n'
with open(SUMMARY, 'w', newline='\n', encoding='utf-8') as f:
    f.write(summary)
_pef.close()
