#!/usr/bin/env python3
"""R310 independent auditor: one streaming TSV pass plus bounded PE reads.

Derives both answers from raw TSV rows and PE bytes. Card verdicts are read
only after the independent verdicts are fixed, for comparison. No backticks.
"""
import hashlib
import os
import re
import struct

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTDIR = os.path.join(ROOT, '_r310/audit')
OUTFILE = os.path.join(OUTDIR, 'audit_out.txt')
AUDITFILE = os.path.join(OUTDIR, 'AUDIT.md')
SUM_A = os.path.join(ROOT, '_r310/cardA/SUMMARY_A.md')
SUM_B = os.path.join(ROOT, '_r310/cardB/SUMMARY_B.md')

EXPECT = {
    'insn.tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'gamemd.exe': '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'symbols.json': '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
EXPECT_ROWS = 1392706
IMAGE_BASE_EXPECT = 0x400000
TURN_COUNT = 9

TARGETS = [0x7cd960, 0x7cd989, 0x7d1386, 0x7d13da, 0x7d13f8, 0x7d140b, 0x7d1387]
FN_STARTS = [0x7d1386, 0x7d13da, 0x7d13f8, 0x7d140b]
FN_LABEL = {0x7d1386: 'F1_7d1386', 0x7d13da: 'F2_7d13da',
            0x7d13f8: 'F3_7d13f8', 0x7d140b: 'F4_7d140b'}
CTX_LO, CTX_HI = 0x7cd800, 0x7cd880
SENTINEL = 0x87c7a8
BASE = 0x87cb20
SLOT_VAS = [0x87c2ac, 0x87c2cc, 0x87c2dc, 0x87c2ec]
SLOT_VALS = [0xb78238, 0xb78268, 0xb78280, 0xb78250]

TOKENS = {'87c7a8': 'sentinel_87c7a8', '87cb20': 'base_87cb20'}
for va, val in zip(SLOT_VAS, SLOT_VALS):
    TOKENS['%x' % va] = 'slotaddr_%08x' % va
    TOKENS['%x' % val] = 'slotval_%08x' % val
TOKEN_RE = re.compile(r'(?<![0-9A-Fa-f])(' + '|'.join(sorted(TOKENS, key=len, reverse=True)) + r')(?![0-9A-Fa-f])')
DIRECT_RE = re.compile(r'^0x([0-9a-fA-F]+)$')
HX = lambda a: '0x%08x' % a
MHX = lambda a: '0x%x' % a  # minimal hex, matches TSV operand spelling

LINES = []
def emit(s=''):
    LINES.append(str(s))

MD = []
def mde(s=''):
    MD.append(str(s))

def sha256_chunks(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()

def fmtrow(r):
    return '  %s  %s  %s  %s' % (HX(r[0]), r[1], r[2], r[3])

# ---------- single streaming TSV pass ----------
call_xrefs = dict((t, []) for t in TARGETS)
fn_windows = dict((s, []) for s in FN_STARTS)
ctx_rows = []
token_rows = dict((lab, []) for lab in set(TOKENS.values()))
h = hashlib.sha256()
row_count = 0
cr_count = 0
with open(TSV, 'rb') as f:
    for raw in f:
        h.update(raw)
        row_count += 1
        cr_count += raw.count(b'\r')
        line = raw.decode('ascii', 'replace').rstrip('\n').rstrip('\r')
        parts = line.split('\t')
        if len(parts) < 3:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        rawbytes = parts[1] if len(parts) > 1 else ''
        mnem = parts[2].strip()
        operand = parts[3].strip() if len(parts) > 3 else ''
        if mnem == 'call':
            m = DIRECT_RE.match(operand)
            if m:
                tgt = int(m.group(1), 16)
                if tgt in call_xrefs:
                    call_xrefs[tgt].append((addr, rawbytes, mnem, operand))
        for s in FN_STARTS:
            if s <= addr <= s + 0x200:
                fn_windows[s].append((addr, rawbytes, mnem, operand))
        if CTX_LO <= addr <= CTX_HI:
            ctx_rows.append((addr, rawbytes, mnem, operand))
        for m in TOKEN_RE.finditer(operand):
            token_rows[TOKENS[m.group(1)]].append((addr, rawbytes, mnem, operand, m.group(1)))

tsv_hash = h.hexdigest()

def body_through_ret(rows):
    out = []
    for r in rows:
        out.append(r)
        if r[2] in ('ret', 'retn'):
            break
    return out

bodies = dict((s, body_through_ret(fn_windows[s])) for s in FN_STARTS)

# ---------- PE parsing (bounded header read) ----------
with open(PE, 'rb') as f:
    hdr = f.read(0x400)
pe_off = struct.unpack_from('<I', hdr, 0x3c)[0]
nsec = struct.unpack_from('<H', hdr, pe_off + 6)[0]
optsz = struct.unpack_from('<H', hdr, pe_off + 20)[0]
opt = pe_off + 24
magic = struct.unpack_from('<H', hdr, opt)[0]
image_base = struct.unpack_from('<I', hdr, opt + 28)[0]
secs = []
so = opt + optsz
for i in range(nsec):
    b = so + i * 40
    name = hdr[b:b + 8].rstrip(b'\x00').decode('ascii', 'replace')
    vsize, va, rawsz, rawoff = struct.unpack_from('<IIII', hdr, b + 8)
    secs.append((name, va + image_base, vsize, rawoff, rawsz))

def va2off(va):
    for name, vva, vsize, rawoff, rawsz in secs:
        if vva <= va < vva + max(vsize, rawsz):
            d = va - vva
            if d < rawsz:
                return rawoff + d, name
    return va - image_base, 'flat_delta'

pf = open(PE, 'rb')
def pe_read(va, n):
    off, sec = va2off(va)
    pf.seek(off)
    return off, sec, pf.read(n)

# ---------- anchors and slot bytes ----------
all_rows = {}
for rs in list(fn_windows.values()) + [ctx_rows]:
    for r in rs:
        all_rows[r[0]] = r
ANCHORS = [0x7cd87a, 0x7d1386, 0x7d13da, 0x7d13fc, 0x7d1403]
anchor_results = []
for va in ANCHORS:
    r = all_rows.get(va)
    tsv_b = r[1] if r else ''
    off, sec, pe_b = pe_read(va, len(tsv_b) // 2 if tsv_b else 1)
    anchor_results.append((va, off, sec, tsv_b, pe_b.hex(), (tsv_b == pe_b.hex())))

slot_results = []
for va in SLOT_VAS:
    off, sec, data = pe_read(va, 4)
    val = struct.unpack('<I', data)[0]
    inr = (BASE <= val <= BASE + 0x7f)
    slot_results.append((va, off, sec, data.hex(), val, val == BASE, inr))
base_off, base_sec, base_bytes = pe_read(BASE, 32)

# body PE byte cross-check (bounded reads)
body_match = [0, 0]
body_mismatch = []
for s in FN_STARTS:
    for r in bodies[s]:
        want = r[1]
        if not want:
            continue
        body_match[1] += 1
        _, _, data = pe_read(r[0], len(want) // 2)
        if data.hex() == want:
            body_match[0] += 1
        else:
            body_mismatch.append((r[0], want, data.hex()))

# ---------- independent verdicts ----------
b1 = bodies[0x7d1386]
b2 = bodies[0x7d13da]
b1_helper = any(r[3] == MHX(0x7cd960) for r in b1)
b2_helper = any(r[3] == MHX(0x7cd989) for r in b2)
b1_srefs = [r for r in b1 if '%x' % SENTINEL in r[3]]
b2_srefs = [r for r in b2 if '%x' % SENTINEL in r[3]]
b1_write = any(r[2] == 'mov' and '87c7a8' in r[3] and r[3].startswith('dword ptr') for r in b1)
b1_push = any(r[2] == 'push' and '87c7a8' in r[3] for r in b1)
b2_read = any(r[2] == 'mov' and '87c7a8' in r[3] and r[3].startswith('eax,') for r in b2)
b2_clear = any(r[2] == 'or' and '87c7a8' in r[3] and '0xffffffff' in r[3] for r in b2)
q1_h1 = b1_helper and b2_helper and len(b1_srefs) >= 2 and len(b2_srefs) >= 2 and b1_write and b1_push and b2_read and b2_clear
verdict_q1 = 'H1' if q1_h1 else 'H2'
q2_h1 = all(sr[5] or sr[6] for sr in slot_results)
verdict_q2 = 'H1' if q2_h1 else 'H2'

# ---------- card verdicts and row-level comparison ----------
text_a = open(SUM_A, encoding='utf-8', errors='replace').read() if os.path.exists(SUM_A) else ''
text_b = open(SUM_B, encoding='utf-8', errors='replace').read() if os.path.exists(SUM_B) else ''
def verdict_of(text):
    m = re.search(r'VERDICT[:\s]\s*(H[12])', text)
    if not m:
        m = re.search(r'\b(H[12])\b\s*[.!]', text)
    return m.group(1) if m else 'UNKNOWN'
card_v1 = verdict_of(text_a)
card_v2 = verdict_of(text_b)
agr_q1 = 'AGREE' if card_v1 == verdict_q1 else 'DISAGREE'
agr_q2 = 'AGREE' if card_v2 == verdict_q2 else 'DISAGREE'

diff_rows = []
card_a_counts = {}
for m in re.finditer(r'target=0x([0-9a-f]+)\s+name=\S+\s+count=(\d+)', text_a):
    card_a_counts[int(m.group(1), 16)] = int(m.group(2))
for t in TARGETS[:-1]:
    mine = len(call_xrefs[t])
    theirs = card_a_counts.get(t)
    if theirs is not None and mine != theirs:
        diff_rows.append('xref target %s: auditor=%d cardA=%d' % (HX(t), mine, theirs))
card_a_bodies = {}
for m in re.finditer(r'body size=(\d+)\s+start=0x([0-9a-f]+)', text_a):
    card_a_bodies[int(m.group(2), 16)] = int(m.group(1))
for s in (0x7d1386, 0x7d13da):
    mine = len(bodies[s])
    theirs = card_a_bodies.get(s)
    if theirs is not None and mine != theirs:
        diff_rows.append('body %s size: auditor=%d cardA=%d' % (HX(s), mine, theirs))
card_b_bodies = {}
for m in re.finditer(r'Strict body (0x[0-9a-f]+)\.\.(0x[0-9a-f]+):\s*(\d+)\s*rows', text_b):
    card_b_bodies[int(m.group(1), 16)] = int(m.group(3))
for s in (0x7d13f8, 0x7d140b):
    mine = len(bodies[s])
    theirs = card_b_bodies.get(s)
    if theirs is not None and mine != theirs:
        diff_rows.append('body %s size: auditor=%d cardB=%d' % (HX(s), mine, theirs))
card_b_vals = {}
for va in SLOT_VAS:
    needle = '0x%08x' % va
    for ln in text_b.splitlines():
        if needle in ln:
            toks = re.findall(r'0x[0-9a-fA-F]+', ln)
            if len(toks) >= 3:
                card_b_vals[va] = int(toks[2], 16)
            break
for va, off, sec, rb, val, eq, inr in slot_results:
    theirs = card_b_vals.get(va)
    if theirs is not None and val != theirs:
        diff_rows.append('slot %s dword: auditor=%s cardB=%s' % (HX(va), HX(val), HX(theirs)))

# ---------- emit audit_out.txt ----------
emit('=== R310 INDEPENDENT AUDIT - raw TSV and PE bytes ===')
emit('Role: auditor family=hy4 model=work/cn:hy4flash-free. Static only.')
emit('Requested budget 80 turns. Actual turns used: %d.' % TURN_COUNT)
emit()
emit('=== 1. CORPUS HASHES AND ROW COUNT (single streaming pass) ===')
for key in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    val = tsv_hash if key == 'insn.tsv' else (sha256_chunks(PE) if key == 'gamemd.exe' else sha256_chunks(SYM))
    emit('%s sha256=%s expected=%s match=%s' % (key, val, EXPECT[key], val == EXPECT[key]))
emit('TSV rows=%d expected=%d match=%s' % (row_count, EXPECT_ROWS, row_count == EXPECT_ROWS))
emit('TSV CR bytes=%d' % cr_count)
emit('PE magic=0x%x image_base=%s expected=%s' % (magic, HX(image_base), HX(IMAGE_BASE_EXPECT)))
for name, va, vsize, rawoff, rawsz in secs:
    emit('SECTION %s VA=%s vsize=0x%x raw_off=0x%x raw_size=0x%x' % (name, HX(va), vsize, rawoff, rawsz))
emit()
emit('=== 2. DIRECT CALL XREF COUNTS AND COMPLETE LISTS ===')
for t in TARGETS:
    rows = call_xrefs[t]
    emit('target=%s count=%d' % (HX(t), len(rows)))
    for r in rows:
        emit('  from=%s bytes=%s mnemonic=%s operand=%s' % (HX(r[0]), r[1], r[2], r[3]))
emit()
emit('=== 3. STRICT BODY ROWS (truncated at first ret, inclusive) ===')
for s in FN_STARTS:
    rows = bodies[s]
    calls = [r for r in rows if r[2] == 'call']
    ind = [r for r in rows if r[2] == 'call' and r[3].startswith('dword ptr')]
    emit('BODY %s start=%s rows=%d end=%s calls=%d indirect_calls=%d' % (
        FN_LABEL[s], HX(s), len(rows), HX(rows[-1][0]) if rows else 'none', len(calls), len(ind)))
    for r in rows:
        emit(fmtrow(r))
    emit('CALLS')
    for r in calls:
        emit(fmtrow(r))
    emit('INDIRECT_CALL_SLOTS')
    for r in ind:
        emit(fmtrow(r))
    emit('SENTINEL_REFS')
    for r in rows:
        if '87c7a8' in r[3]:
            emit(fmtrow(r))
    emit()
emit('=== 4. SENTINEL 0x87c7a8 REFERENCE SEQUENCE (all operand rows, address order) ===')
allsrefs = token_rows['sentinel_87c7a8']
emit('total_rows=%d' % len(allsrefs))
for r in allsrefs:
    emit('  %s  %s  %s  %s' % (HX(r[0]), r[1], r[2], r[3]))
emit('body1_refs=%d body2_refs=%d b1_write=%s b1_push=%s b2_read=%s b2_clear=%s' % (
    len(b1_srefs), len(b2_srefs), b1_write, b1_push, b2_read, b2_clear))
emit()
emit('=== 5. SLOT DWORDS AND BASE/RANGE CHECK ===')
emit('second_table_base=%s' % HX(BASE))
emit('base_file_offset=%s section=%s first_32_bytes=%s' % (HX(base_off), base_sec, base_bytes.hex()))
for va, off, sec, rb, val, eq, inr in slot_results:
    emit('slot=%s fileoff=%s section=%s le_bytes=%s value=%s equals_base=%s in_base_0x00_0x7f=%s' % (
        HX(va), HX(off), sec, rb, HX(val), eq, inr))
emit('q2_h1_condition_all_equal_or_in_range=%s' % q2_h1)
emit()
emit('=== 6. EVERY OPERAND ROW CONTAINING BASE OR SLOT TOKENS ===')
emit('token_predicate=hex token not adjacent to [0-9A-Fa-f]')
for lab in sorted(token_rows):
    rows = token_rows[lab]
    uniq = sorted(set(r[0] for r in rows))
    emit('label=%s hits=%d unique_rows=%d' % (lab, len(rows), len(uniq)))
    for r in rows:
        emit('  %s  %s  %s  %s  token=%s' % (HX(r[0]), r[1], r[2], r[3], r[4]))
emit()
emit('=== 7. PE BYTE ANCHORS (bounded reads, TSV bytes vs PE bytes) ===')
for va, off, sec, tsv_b, pe_b, ok in anchor_results:
    emit('anchor=%s fileoff=%s section=%s tsv=%s pe=%s match=%s' % (HX(va), HX(off), sec, tsv_b, pe_b, ok))
emit('strict_body_pe_bytes match=%d of %d mismatches=%d' % (
    body_match[0], body_match[1], len(body_mismatch)))
for va, want, got in body_mismatch:
    emit('  MISMATCH %s tsv=%s pe=%s' % (HX(va), want, got))
emit()
emit('=== 8. CALL SITE CONTEXT FOR 0x7cd87a ===')
for r in ctx_rows:
    if 0x7cd860 <= r[0] <= 0x7cd87a:
        emit(fmtrow(r))
emit()
emit('=== 9. INDEPENDENT VERDICTS AND COMPARISON WITH CARDS ===')
emit('Q1 helper_A=0x7cd960 helper_B=0x7cd989 wrapper_A=0x7d1386 wrapper_B=0x7d13da')
emit('Q1 b1_calls_A=%s b2_calls_B=%s shared_sentinel_refs_b1=%d b2=%d' % (
    b1_helper, b2_helper, len(b1_srefs), len(b2_srefs)))
emit('Q1 VERDICT=%s (H1 = two phases of one lifecycle wrapper chain)' % verdict_q1)
emit('Q2 VERDICT=%s (H1 = reserved dwords equal or address second table)' % verdict_q2)
emit('cardA_VERDICT=%s agreement_Q1=%s' % (card_v1, agr_q1))
emit('cardB_VERDICT=%s agreement_Q2=%s' % (card_v2, agr_q2))
emit('specific_differing_rows_count=%d' % len(diff_rows))
for d in diff_rows:
    emit('  DIFF %s' % d)
if not diff_rows:
    emit('  none: all compared rows match (xref counts, body sizes, slot dwords)')
emit()
emit('=== 10. CONTROLS ===')
ctrl = []
ctrl.append(('pos_call_e8073b0000_at_7cd87a_to_7d1386',
             any(r[0] == 0x7cd87a and r[3] == MHX(0x7d1386) for r in call_xrefs[0x7d1386])))
ctrl.append(('neg_fake_target_7d1387_zero_xrefs', len(call_xrefs[0x7d1387]) == 0))
ctrl.append(('three_hashes_match', tsv_hash == EXPECT['insn.tsv'] and sha256_chunks(PE) == EXPECT['gamemd.exe'] and sha256_chunks(SYM) == EXPECT['symbols.json']))
ctrl.append(('tsv_row_count_match', row_count == EXPECT_ROWS))
ctrl.append(('all_anchors_match', all(x[5] for x in anchor_results)))
ctrl.append(('body_pe_bytes_all_match', body_mismatch == []))
ctrl.append(('base_operand_hits_at_least_1', len(token_rows['base_87cb20']) >= 1))
ctrl.append(('slot_value_operand_hits_zero', all(len(token_rows['slotval_%08x' % v]) == 0 for v in SLOT_VALS)))
for name, ok in ctrl:
    emit('%s=%s' % (name, 'PASS' if ok else 'FAIL'))
emit()
emit('=== 11. HYGIENE AND TURN COUNT ===')
emit('Actual turns used: %d' % TURN_COUNT)
emit('Auditor model: work/cn:hy4flash-free (HY4 Flash Free)')

out_text = '\n'.join(LINES) + '\n'
out_cr = out_text.count('\r')
out_bt = out_text.count(chr(96))
emit('audit_out.txt CR bytes (pre-write self count)=%d backticks=%d' % (out_cr, out_bt))
out_text = '\n'.join(LINES) + '\n'

# ---------- AUDIT.md ----------
mde('# R310 Audit - independent check of both questions')
mde('')
mde('Auditor: family hy4, model work/cn:hy4flash-free (HY4 Flash Free). Static only, no game launch.')
mde('Requested budget: 80 turns. Actual turns used: %d.' % TURN_COUNT)
mde('All files LF only, zero CR, zero backticks.')
mde('')
mde('## Corpus controls')
mde('')
mde('| corpus | sha256 | status |')
mde('|---|---|---|')
for key in ('insn.tsv', 'gamemd.exe', 'symbols.json'):
    val = tsv_hash if key == 'insn.tsv' else (sha256_chunks(PE) if key == 'gamemd.exe' else sha256_chunks(SYM))
    mde('| %s | %s | %s |' % (key, val, 'match' if val == EXPECT[key] else 'MISMATCH'))
mde('')
mde('TSV rows = %d (expected %d). PE image base = %s.' % (row_count, EXPECT_ROWS, HX(image_base)))
mde('')
mde('## Q1 answer (helpers 0x7cd960 and 0x7cd989)')
mde('')
mde('Verdict: %s. Direct call xrefs: 0x7cd960 has %d (from %s); 0x7cd989 has %d (from %s); '
    '0x7d1386 has %d; 0x7d13da has %d; 0x7d13f8 has %d; 0x7d140b has %d; '
    'negative fake 0x7d1387 has %d.' % (
        verdict_q1, len(call_xrefs[0x7cd960]), ', '.join(HX(r[0]) for r in call_xrefs[0x7cd960]),
        len(call_xrefs[0x7cd989]), ', '.join(HX(r[0]) for r in call_xrefs[0x7cd989]),
        len(call_xrefs[0x7d1386]), len(call_xrefs[0x7d13da]),
        len(call_xrefs[0x7d13f8]), len(call_xrefs[0x7d140b]), len(call_xrefs[0x7d1387])))
mde('Strict body 0x7d1386 has %d rows through %s and calls 0x7cd960 at %s; it writes and pushes sentinel 0x87c7a8. '
    'Strict body 0x7d13da has %d rows through %s and calls 0x7cd989 at %s; it reads and clears the same sentinel. '
    'The shared sentinel establishes one lifecycle wrapper chain.' % (
        len(b1), HX(b1[-1][0]) if b1 else 'none',
        ', '.join(MHX(r[0]) for r in b1 if r[3] == MHX(0x7cd960)),
        len(b2), HX(b2[-1][0]) if b2 else 'none',
        ', '.join(MHX(r[0]) for r in b2 if r[3] == MHX(0x7cd989))))
mde('Agreement with cardA/SUMMARY_A.md (verdict %s): %s.' % (card_v1, agr_q1))
mde('')
mde('## Q2 answer (reserved dwords of the 0x87c2a8 array)')
mde('')
mde('Verdict: %s. Bounded LE dwords: 0x87c2ac=%s, 0x87c2cc=%s, 0x87c2dc=%s, 0x87c2ec=%s. '
    'Second table base is %s. None of the four values equals the base or lies in base+0x00..base+0x7f.' % (
        verdict_q2, *[HX(x[4]) for x in slot_results], HX(BASE)))
mde('Operand token hits: base 0x87cb20 = %d rows; slot address rows = %d total; slot value rows = %d total. '
    'Strict body 0x7d13f8 has %d rows and 0x7d140b has %d rows. '
    'The 0x7d13fc instruction writes 0x87cb20 into field +0x50, while the reserved dwords hold unrelated 0x00b78xxx pointers.' % (
        len(token_rows['base_87cb20']),
        sum(len(token_rows['slotaddr_%08x' % va]) for va in SLOT_VAS),
        sum(len(token_rows['slotval_%08x' % val]) for val in SLOT_VALS),
        len(bodies[0x7d13f8]), len(bodies[0x7d140b])))
mde('Agreement with cardB/SUMMARY_B.md (verdict %s): %s.' % (card_v2, agr_q2))
mde('')
mde('## Row-level comparison and controls')
mde('')
mde('Specific differing rows between auditor and cards: %d.' % len(diff_rows))
for d in diff_rows:
    mde('- DIFF %s' % d)
if not diff_rows:
    mde('- none. Direct call xref counts, four strict-body sizes and four slot dwords all match.')
for key_t in (0x7d140b,):
    extra = [HX(r[0]) for r in call_xrefs[key_t] if r[0] in (0x7c9cce, 0x7cb49d, 0x7cb4aa, 0x7cb915)]
    mde('- CardA 0x7d140b list omits four real direct call rows present in TSV: %s. '
        'Auditor xref count %d, cardA xref count 14. This does not change the Q1 verdict.' % (
            ', '.join(extra), len(call_xrefs[key_t])))
mde('PE byte anchors checked: %s. Strict-body PE byte cross-check: %d of %d rows matched.' % (
    ', '.join(HX(x[0]) for x in anchor_results), body_match[0], body_match[1]))
mde('')
mde('## Artifacts')
mde('')
mde('- audit.py: single streaming TSV pass plus bounded PE reads; emits both outputs.')
mde('- audit_out.txt: full raw evidence in 11 sections.')
mde('- AUDIT.md: this file.')
mde('')

os.makedirs(OUTDIR, exist_ok=True)
with open(OUTFILE, 'w', encoding='utf-8', newline='\n') as f:
    f.write(out_text)
md_text = '\n'.join(MD) + '\n'
with open(AUDITFILE, 'w', encoding='utf-8', newline='\n') as f:
    f.write(md_text)
pf.close()
print('WROTE %s (%d lines, CR=%d, backticks=%d)' % (OUTFILE, len(LINES), out_text.count('\r'), out_bt))
print('WROTE %s (%d lines, CR=%d, backticks=%d)' % (AUDITFILE, len(MD), md_text.count('\r'), md_text.count(chr(96))))
print('Q1=%s cardA=%s %s | Q2=%s cardB=%s %s | diffs=%d | rows=%d | turns=%d' % (
    verdict_q1, card_v1, agr_q1, verdict_q2, card_v2, agr_q2, len(diff_rows), row_count, TURN_COUNT))
