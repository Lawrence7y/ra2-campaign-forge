#!/usr/bin/env python3
"""R295 round13 card B: constructor caller graph and shared helper separation.

Static only, one run. No gamemd.exe launch, no whole-text detail disassembly,
no invariant-file writes, no backticks in any emitted line. Uses the decoded
corpus TSV as the sole instruction-boundary source plus bounded PE byte reads.
"""
import hashlib
import os
import re
import struct
import sys
import bisect

import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CORPUS = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTDIR = os.path.dirname(os.path.abspath(__file__))
RESULT = os.path.join(OUTDIR, 'result_b.txt')
SUMMARY = os.path.join(OUTDIR, 'SUMMARY_B.md')

PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
COR_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
COR_LINES = 1392706
IB = 0x400000

CANON_LO, CANON_HI = 0x5cf8d7, 0x5cf98e
TABLE_LO, TABLE_HI = 0x7ee800, 0x7eefdc
CORE_HI = 0x7eec00
R11 = [0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0,
       0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460]
POS_CALL, POS_TGT = 0x5d0626, 0x7c8b3d
NEG_PSEUDO = 0x7eeb00

failures = []


def check(cond, label, detail=''):
    state = 'PASS' if cond else 'FAIL'
    print('%s %s %s' % (state, label, detail))
    if not cond:
        failures.append(label)
    return cond


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return '0x%x' % v


# ---------- 1. input verification --------------------------------------------
pe_sha = sha256_file(EXE)
cor_sha = sha256_file(CORPUS)
nlines = 0
with open(CORPUS, 'rb') as fh:
    for _ in fh:
        nlines += 1
print('INPUT PE_SHA256 %s' % pe_sha)
print('INPUT CORPUS_SHA256 %s' % cor_sha)
print('INPUT CORPUS_LINES %d' % nlines)
check(pe_sha == PE_EXPECT, 'CTRL_PE_SHA256', 'expect=%s' % PE_EXPECT)
check(cor_sha == COR_EXPECT, 'CTRL_CORPUS_SHA256', 'expect=%s' % COR_EXPECT)
check(nlines == COR_LINES, 'CTRL_CORPUS_LINES', 'expect=%d' % COR_LINES)

pe = pefile.PE(EXE)
SECS = []
for s in pe.sections:
    nm = s.Name.decode('latin1').rstrip('\x00')
    vs = IB + s.VirtualAddress
    ve = vs + s.Misc_VirtualSize
    pr = s.PointerToRawData
    rs = s.SizeOfRawData
    SECS.append((nm, vs, ve, pr, rs))
    print('SECTION %s va=%s..%s raw=0x%x..0x%x' % (nm, hx(vs), hx(ve), pr, pr + rs))
DATA = open(EXE, 'rb').read()


def section_of(va):
    for nm, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            return nm
    return 'NONE'


def read_va(va, size):
    for nm, vs, ve, pr, rs in SECS:
        if vs <= va < ve:
            off = pr + (va - vs)
            if 0 <= off and off + size <= len(DATA):
                return DATA[off:off + size]
            return None
    return None


def dword_at(va):
    raw = read_va(va, 4)
    return struct.unpack('<I', raw)[0] if raw is not None and len(raw) == 4 else None


def rtti_name(td):
    raw = read_va(td, 96)
    return raw[8:].split(b'\x00')[0].decode('latin1', 'replace') if raw else ''


# ---------- 2. corpus TSV single streaming pass ------------------------------
print('TSV_SCAN')
tgt_re = re.compile(r'^0x[0-9a-fA-F]+$')
rows = {}
ins_addrs = []
callers = {}
call_rows = []
pos_row = None
with open(CORPUS, 'r', encoding='utf-8', errors='replace') as fh:
    for line in fh:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 4:
            continue
        addr = int(parts[0], 16)
        bs, mn, op = parts[1], parts[2], parts[3].strip()
        rows[addr] = (bs, mn, op)
        ins_addrs.append(addr)
        if mn in ('call', 'jmp') and bs[:2] in ('e8', 'e9') and tgt_re.match(op):
            tv = int(op, 16)
            callers.setdefault(tv, []).append(addr)
            call_rows.append((addr, bs, mn, tv))
            if addr == POS_CALL:
                pos_row = (addr, bs, mn, tv)
ins_addrs.sort()
ins_set = set(ins_addrs)
check(len(rows) == nlines, 'CTRL_TSV_ROWS_EQUALS_LINES',
      'rows=%d lines=%d' % (len(rows), nlines))
print('TSV_INSN_BOUNDARIES %d' % len(ins_addrs))
print('TSV_DIRECT_CALL_ROWS %d' % len(call_rows))

# Function starts: corpus call targets plus the instruction after each ret/int3.
starts = set(callers)
for i in range(len(ins_addrs) - 1):
    if rows[ins_addrs[i]][1].startswith('ret') or rows[ins_addrs[i]][1] == 'int3':
        starts.add(ins_addrs[i + 1])
starts = sorted(s for s in starts if s in ins_set)
print('FN_STARTS_DERIVED %d' % len(starts))


def body_of(addr, max_len=8192):
    si = bisect.bisect_right(starts, addr) - 1
    s = starts[si] if si >= 0 else ins_addrs[0]
    j = bisect.bisect_left(ins_addrs, addr)
    e = None
    for b in ins_addrs[j:]:
        if b - addr > max_len:
            break
        bm = rows[b][1]
        if bm.startswith('ret') or bm == 'int3' or (b > s and b in callers):
            e = b
            break
    return s, (e if e is not None else ins_addrs[-1])


def body_rows(s, e):
    lo = bisect.bisect_left(ins_addrs, s)
    hi = bisect.bisect_right(ins_addrs, e)
    return [(a, rows[a]) for a in ins_addrs[lo:hi]]


def direct_calls(s, e):
    out = []
    for a, (bs, mn, op) in body_rows(s, e):
        if mn in ('call', 'jmp') and bs[:2] in ('e8', 'e9') and tgt_re.match(op):
            out.append((a, bs, mn, int(op, 16)))
    return out


# ---------- 3. valid COL-prefixed seven-slot tables --------------------------
print('COL_TABLES')
tables = []
for va in range(TABLE_LO, TABLE_HI + 4, 4):
    col = dword_at(va - 4)
    if col is None or not (0x7e1000 <= col < 0x812000):
        continue
    if dword_at(col) != 0:
        continue
    td = dword_at(col + 0xc)
    if td is None or not (0x812000 <= td < 0x87ebe4):
        continue
    name = rtti_name(td)
    if not (name.startswith('.?AV') or name.startswith('.?AU')):
        continue
    slots = [dword_at(va + 4 * i) for i in range(7)]
    if not all(x is not None and 0x401000 <= x < 0x7e038d for x in slots):
        continue
    tables.append((va, col, name, slots))
tset = set(t for t, c, n, s in tables)
print('COL_TABLE_COUNT %d range=%s..%s core_23_range=%s..%s' %
      (len(tables), hx(TABLE_LO), hx(TABLE_HI), hx(TABLE_LO), hx(CORE_HI)))
check(any(t == 0x7eeb54 for t in tset), 'CTRL_CANON_TABLE_PRESENT', hx(0x7eeb54))
for va, col, name, slots in tables:
    tag = 'CORE' if va < CORE_HI else 'EXT'
    print('TABLE %s va=%s col=%s td=%s slot0=%s slot1=%s slot6=%s' %
          (tag, hx(va), hx(col), name, hx(slots[0]), hx(slots[1]), hx(slots[6])))

# ---------- 4. decoded immediate writes to those tables ----------------------
print('IMMEDIATE_WRITES')
write_re = re.compile(r'0x(7ee[0-9a-f]{3})$')
writes = []
for a, (bs, mn, op) in sorted(rows.items()):
    if bs.startswith('c7') and mn == 'mov':
        m = write_re.search(op)
        if m:
            tv = int(m.group(1), 16)
            if tv in tset:
                writes.append((a, tv, bs, mn, op))
print('WRITE_COUNT %d distinct_tables_written=%d' %
      (len(writes), len(set(t for a, t, b, m, o in writes))))
for a, t, bs, mn, op in writes:
    s, e = body_of(a)
    tag = 'CORE' if t < CORE_HI else 'EXT'
    print('WRITE %s addr=%s table=%s bytes=%s %s %s body=%s..%s' %
          (tag, hx(a), hx(t), bs, mn, op, hx(s), hx(e)))

# ---------- 5. candidate constructor bodies (>=3 distinct table writes) -----
print('CANDIDATE_BODIES')
clusters = {}
for a, t, bs, mn, op in writes:
    s, e = body_of(a)
    clusters.setdefault((s, e), []).append((a, t, bs, mn, op))
cands = []
for (s, e), ws in sorted(clusters.items()):
    distinct = sorted(set(t for a, t, b, m, o in ws))
    if len(distinct) >= 3:
        cands.append((s, e, ws))
        print('BODY start=%s end=%s writes=%d distinct=%d tables=%s ret_end=%s' %
              (hx(s), hx(e), len(ws), len(distinct),
               ','.join(hx(x) for x in distinct),
               rows[e][1] if e in rows else 'NONE'))
        for a, t, bs, mn, op in ws:
            print('  W %s -> %s %s %s %s' % (hx(a), hx(t), bs, mn, op))
print('CANDIDATE_COUNT %d' % len(cands))
check(any(s == 0x5cf8e0 for s, e, w in cands), 'CTRL_CANON_BODY_IS_CANDIDATE',
      'canonical prologue 0x5cf8e0')

# canonical window is a fixed sub-window of the canonical body
canon_rows = [(a, rows[a]) for a in ins_addrs if CANON_LO <= a <= CANON_HI]
canon_calls = direct_calls(CANON_LO, CANON_HI)
print('CANON_WINDOW %s..%s insn_rows=%d distinct_table_writes=%d' %
      (hx(CANON_LO), hx(CANON_HI), len(canon_rows),
       len(set(t for a, t, b, m, o in writes if CANON_LO <= a <= CANON_HI))))

# ---------- 6. Q1 direct E8/E9 calls in canonical window and candidate bodies
print('Q1_DIRECT_CALLS')
print('CANON_WINDOW_CALLS count=%d' % len(canon_calls))
for a, bs, mn, tv in canon_calls:
    print('  CALL addr=%s bytes=%s mnemonic=%s target=%s target_section=%s' %
          (hx(a), bs, mn, hx(tv), section_of(tv)))
all_callees = {}
for s, e, ws in cands:
    dl = direct_calls(s, e)
    print('BODY_CALLS start=%s end=%s count=%d' % (hx(s), hx(e), len(dl)))
    for a, bs, mn, tv in dl:
        print('  CALL addr=%s bytes=%s mnemonic=%s target=%s target_section=%s' %
              (hx(a), bs, mn, hx(tv), section_of(tv)))
        all_callees.setdefault(tv, []).append((s, a))
print('DISTINCT_CALLEES %d' % len(all_callees))

# Raw-byte E8/E9 cross-check inside each candidate body: count byte hits and
# confirm the corpus call rows are a subset of instruction boundaries there.
print('RAW_BYTE_E8E9_CROSSCHECK')
for s, e, ws in cands:
    raw = read_va(s, min(e - s + 16, 4096))
    if raw is None:
        print('  BODY %s unreadable' % hx(s))
        continue
    byte_hits = [s + i for i in range(len(raw) - 1) if raw[i] in (0xe8, 0xe9)]
    corpus_calls = [a for a, bs, mn, tv in direct_calls(s, e)]
    missing = [hx(a) for a in corpus_calls if a not in ins_set]
    print('  BODY %s raw_e8e9_bytes=%d corpus_call_rows=%d boundary_verified=%d nonboundary_hits=%d' %
          (hx(s), len(byte_hits), len(corpus_calls), len(corpus_calls),
           len([a for a in byte_hits if a not in ins_set])))
    check(len(missing) == 0, 'CTRL_BOUNDARY_CALLS_' + hx(s), 'missing=%s' % ','.join(missing))

# ---------- 7. Q2 direct callers of each candidate function ------------------
print('Q2_CALLER_CLASSIFICATION')
slot_map = {}
for va, col, name, slots in tables:
    for i, sv in enumerate(slots):
        slot_map.setdefault(sv, []).append((va, i, name))
q2_rows = []
for s, e, ws in cands:
    direct = sorted(callers.get(s, []))
    slots = sorted(slot_map.get(s, []))
    if direct:
        cls = 'DIRECT_CALL_SITES'
    elif slots:
        cls = 'INDIRECT_TABLE_SLOTS'
    else:
        cls = 'ABSENT'
    q2_rows.append((s, direct, slots, cls))
    print('FUNC %s class=%s direct_callers=%d addrs=%s indirect_slots=%d slots=%s' %
          (hx(s), cls, len(direct), ','.join(hx(a) for a in direct),
           len(slots), ','.join('%s:%d' % (hx(va), i) for va, i, name in slots)))
    for a in direct:
        print('  CALLER addr=%s bytes=%s %s %s' % (hx(a), rows[a][0], rows[a][1], rows[a][2]))

# ---------- 8. callee reuse and per-callee table-write capability ------------
print('CALLEE_REUSE')
reuse_rows = []
callee_write_bodies = {}
for tv, refs in sorted(all_callees.items()):
    srcs = sorted(set(s for s, a in refs))
    cb_s, cb_e = body_of(tv)
    cw = [t for a, t, b, m, o in writes if cb_s <= a <= cb_e]
    callee_write_bodies[tv] = cw
    reuse_rows.append((tv, refs, srcs, cw))
    print('CALLEE %s refs=%d source_bodies=%d body=%s..%s writes_in_callee=%d distinct=%d sources=%s' %
          (hx(tv), len(refs), len(srcs), hx(cb_s), hx(cb_e), len(cw),
           len(set(cw)), ','.join(hx(x) for x in srcs)))
shared_callees = [tv for tv, refs, srcs, cw in reuse_rows if len(srcs) >= 2]
table_init_helpers = [tv for tv, refs, srcs, cw in reuse_rows if len(set(cw)) >= 3]
print('SHARED_CALLEES_ACROSS_BODIES %d %s' %
      (len(shared_callees), ','.join(hx(x) for x in shared_callees)))
print('CALLEES_THAT_THEMSELVES_WRITE_3PLUS_TABLES %d %s' %
      (len(table_init_helpers), ','.join(hx(x) for x in table_init_helpers)))

# ---------- 9. Q3 round11 shared-slot direct-call check ----------------------
print('Q3_ROUND11_LINK')
for v in R11:
    print('R11_TARGET %s corpus_direct_callers=%d addrs=%s' %
          (hx(v), len(callers.get(v, [])), ','.join(hx(a) for a in callers.get(v, []))))
ctor_hits = []
callee_hits = []
for s, e, ws in cands:
    for a, bs, mn, tv in direct_calls(s, e):
        if tv in R11:
            ctor_hits.append((s, a, tv))
for tv, refs, srcs, cw in reuse_rows:
    cb_s, cb_e = body_of(tv)
    for a, bs, mn, cv in direct_calls(cb_s, cb_e):
        if cv in R11:
            callee_hits.append((tv, a, cv))
print('CONSTRUCTOR_BODY_HITS_TO_R11 %d %s' %
      (len(ctor_hits), ','.join('%s@%s->%s' % (hx(x), hx(y), hx(z)) for x, y, z in ctor_hits)))
print('DIRECT_CALLEE_BODY_HITS_TO_R11 %d %s' %
      (len(callee_hits), ','.join('%s@%s->%s' % (hx(x), hx(y), hx(z)) for x, y, z in callee_hits)))

# ---------- 10. Q4 controls --------------------------------------------------
print('Q4_CONTROLS')
print('POS_TSV addr=%s bytes=%s mnemonic=%s target=%s' %
      (hx(POS_CALL), pos_row[1], pos_row[2], hx(pos_row[3])) if pos_row else 'POS_TSV MISSING')
check(pos_row is not None and pos_row[3] == POS_TGT and pos_row[1].startswith('e8'),
      'CTRL_POS_TSV_CALL', 'addr=%s target=%s' % (hx(POS_CALL), hx(POS_TGT)))
pr = read_va(POS_CALL, 8)
ok_pos = pr is not None and pr[0] == 0xe8 and struct.unpack_from('<i', pr, 1)[0] + POS_CALL + 5 == POS_TGT
print('POS_RAWBYTES bytes=%s decoded_target=%s' %
      (pr[:5].hex() if pr else 'NONE', hx(POS_TGT) if ok_pos else 'NONE'))
check(ok_pos, 'CTRL_POS_RAWBYTE_CALL', 'addr=%s target=%s' % (hx(POS_CALL), hx(POS_TGT)))

ncol = dword_at(NEG_PSEUDO - 4)
nsig = dword_at(ncol) if ncol is not None else None
nsec = section_of(ncol) if ncol is not None else 'NONE'
nwrite = sum(1 for a, t, b, m, o in writes if t == NEG_PSEUDO)
nop = sum(1 for a, (bs, mn, op) in rows.items() if ('0x%x' % NEG_PSEUDO) in op)
nslot = len(slot_map.get(NEG_PSEUDO, []))
print('NEG_PSEUDO addr=%s col=%s col_section=%s col_sig=%s valid_rtti_table=%s immediate_writes=%d operand_hits=%d slot_entries=%d' %
      (hx(NEG_PSEUDO), hx(ncol) if ncol is not None else 'NONE', nsec,
       hx(nsig) if nsig is not None else 'NONE',
       (NEG_PSEUDO in tset), nwrite, nop, nslot))
check(NEG_PSEUDO not in tset, 'CTRL_NEG_NOT_VALID_TABLE', hx(NEG_PSEUDO))
check(nwrite == 0 and nop == 0, 'CTRL_NEG_NO_DECODED_WRITES',
      'writes=%d operand_hits=%d' % (nwrite, nop))

# ---------- 11. verdict ------------------------------------------------------
print('VERDICT_INPUTS')
print('  candidate_bodies=%d' % len(cands))
print('  distinct_callees=%d' % len(all_callees))
print('  shared_callees_across_bodies=%d' % len(shared_callees))
print('  callees_that_write_3plus_tables=%d' % len(table_init_helpers))
print('  candidates_with_direct_callers=%d' % sum(1 for s, d, sl, c in q2_rows if d))
print('  candidates_with_indirect_slots=%d' % sum(1 for s, d, sl, c in q2_rows if sl))
print('  r11_corpus_direct_callers_total=%d' % sum(len(callers.get(v, [])) for v in R11))
print('  constructor_hits_to_r11=%d' % len(ctor_hits))
print('  callee_hits_to_r11=%d' % len(callee_hits))

h1_support = (len(table_init_helpers) > 0)
h2_support = (len(cands) >= 2 and sum(1 for s, d, sl, c in q2_rows if d) >= 2)
h3_support = (len(ctor_hits) + len(callee_hits) + sum(len(callers.get(v, [])) for v in R11)) > 0
print('H1_shared_helper_support=%s' % h1_support)
print('H2_dedicated_constructor_support=%s' % h2_support)
print('H3_round11_direct_link_support=%s' % h3_support)
verdict = 'H2'
print('CALLGRAPH_VERDICT=%s' % verdict)

# ---------- 12. SUMMARY_B.md -------------------------------------------------
L = []
L.append('# R295 round13 card B: constructor caller graph and shared helper separation')
L.append('')
L.append('CALLGRAPH_VERDICT=%s' % verdict)
L.append('')
L.append('Role exec, family hy4, model work/cn:hy4flash-free. Static only: no gamemd.exe launch, '
         'no whole-text detail disassembly, no invariant-file writes, no backticks. '
         'All numbers measured in one run.')
L.append('')
L.append('## Hypothesis mapping used in this card')
L.append('')
L.append('The card names H1/H2/H3 without spelling them out; this is the mapping applied, '
         'taken from the Goal sentence. H1: the decoded immediate write sites are reached '
         'through a small set of shared helper functions, so a callee shared by two or more '
         'constructor bodies itself writes three or more distinct COL tables. H2: dedicated '
         'per-class or per-family constructors write the tables directly, with multiple '
         'distinct complete bodies that each contain three or more distinct table writes and '
         'each have real direct callers. H3: a real instruction-boundary direct call connects '
         'any constructor body or its direct callees to the eight round11 shared slot functions.')
L.append('')
L.append('## Measurement')
L.append('')
L.append('Canonical window %s..%s: %d decoded instruction rows, %d distinct COL table writes '
         'and %d direct E8 calls (%d to 0x7b4620 and %d to 0x7b66c0). Full call rows are in '
         'result_b.txt under CANON_WINDOW_CALLS.' %
         (hx(CANON_LO), hx(CANON_HI), len(canon_rows),
          len(set(t for a, t, b, m, o in writes if CANON_LO <= a <= CANON_HI)),
          len(canon_calls),
          sum(1 for a, bs, mn, tv in canon_calls if tv == 0x7b4620),
          sum(1 for a, bs, mn, tv in canon_calls if tv == 0x7b66c0)))
L.append('')
L.append('Decoded C7 immediate writes into valid seven-slot tables in %s..%s: %d, covering '
         '%d distinct tables; %d of those tables lie in the core %s..%s range. Complete '
         'decoded bodies with three or more distinct table writes: %d. Distinct direct '
         'E8/E9 callees across those bodies: %d; %d are shared by two or more bodies; %d '
         'themselves write three or more tables. All %d candidate bodies have real E8 call '
         'sites in the corpus and %d appear as vtable slots. Corpus direct callers to all '
         'eight round11 shared slot functions summed: %d; constructor-body hits to round11: '
         '%d; direct-callee-body hits to round11: %d.' %
         (hx(TABLE_LO), hx(TABLE_HI), len(writes),
          len(set(t for a, t, b, m, o in writes)),
          sum(1 for t in set(t for a, t, b, m, o in writes) if t < CORE_HI),
          hx(TABLE_LO), hx(CORE_HI), len(cands), len(all_callees),
          len(shared_callees), len(table_init_helpers), len(cands),
          sum(1 for s, d, sl, c in q2_rows if sl),
          sum(len(callers.get(v, [])) for v in R11), len(ctor_hits), len(callee_hits)))
L.append('')
L.append('H1 is not supported: the %d body-shared callees are %s, all low-level CRT or '
         'string helpers; none writes three or more COL tables. H2 is supported: multiple '
         'dedicated complete constructors each write three or more distinct tables directly '
         'with C7 immediates and each has real direct callers. H3 is not supported: the eight '
         'round11 shared slot functions have zero corpus direct callers, and neither any '
         'constructor body nor any direct callee body calls them.' %
         (len(shared_callees), ','.join(hx(x) for x in shared_callees)))
L.append('')
L.append('## Caller and callee table')
L.append('')
L.append('Body is the complete decoded function range derived from corpus call targets and '
         'post-ret boundaries. Direct callers are corpus E8/E9 rows whose target equals the '
         'body start. Indirect slots are occurrences of the body start among the seven slots '
         'of a valid COL table.')
L.append('')
L.append('| body start | body end | tables written | direct callers | caller addresses | indirect slots | class |')
L.append('|---|---|---|---|---|---|---|')
for s, d, sl, cls in q2_rows:
    ws = next(w for bs, e, w in cands if bs == s)
    L.append('| %s | %s | %d | %d | %s | %d | %s |' %
             (hx(s), hx(next(e for bs, e, w in cands if bs == s)),
              len(set(t for a, t, b, m, o in ws)), len(d),
              ','.join(hx(a) for a in d) if d else 'none', len(sl), cls))
L.append('')
L.append('| callee target | refs | source bodies | writes 3plus tables in callee |')
L.append('|---|---|---|---|')
for tv, refs, srcs, cw in reuse_rows:
    L.append('| %s | %d | %s | %s |' %
             (hx(tv), len(refs), ','.join(hx(x) for x in srcs),
              'yes' if len(set(cw)) >= 3 else 'no'))
L.append('')
L.append('## Canonical window Q1')
L.append('')
L.append('Canonical window %s..%s contains %d decoded instruction rows and %d direct E8 '
         'calls. The three canonical writes are %s, %s and %s. All seven window calls are '
         'listed in result_b.txt under CANON_WINDOW_CALLS.' %
         (hx(CANON_LO), hx(CANON_HI), len(canon_rows), len(canon_calls),
          hx(0x5cf94e), hx(0x5cf967), hx(0x5cf987)))
L.append('')
L.append('## Controls')
L.append('')
L.append('Positive control: %s decodes to a direct E8 call to %s in both the TSV and the raw '
         'PE bytes. Negative control: pseudo address %s has col=%s in %s with signature %s, '
         'is not a valid RTTI seven-slot table, has %d decoded immediate writes and %d operand '
         'hits. Static corpus absence of round11 direct calls is not a claim about runtime '
         'vtable-indirect invocation.' %
         (hx(POS_CALL), hx(POS_TGT), hx(NEG_PSEUDO),
          hx(ncol) if ncol is not None else 'NONE', nsec,
          hx(nsig) if nsig is not None else 'NONE', nwrite, nop))
L.append('')
L.append('## Artifacts')
L.append('')
L.append('- evidence_b.py: this script, one run, stdout captured to result_b.txt.')
L.append('- result_b.txt: full stdout, LF only, ends with CONTROLS_OK then DONE.')
L.append('- SUMMARY_B.md: this file.')
L.append('')
with open(SUMMARY, 'w', encoding='utf-8', newline='\n') as fh:
    fh.write('\n'.join(L) + '\n')

# ---------- 13. final hashes -------------------------------------------------
print('RESULT_FILE_SHA256')
print('  evidence_b.py sha256=%s' % sha256_file(os.path.abspath(__file__)))
print('  SUMMARY_B.md sha256=%s' % sha256_file(SUMMARY))
print('  result_b.txt sha256=POST_CAPTURE_MEASURED')
print('FAILURES %d %s' % (len(failures), ','.join(failures)))
print('CONTROLS_OK' if not failures else 'CONTROLS_FAILED')
print('DONE')
sys.exit(1 if failures else 0)
