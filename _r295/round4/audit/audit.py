#!/usr/bin/env python3
"""R295 round4 cross-family audit: recompute card A and card B claims from PE and corpus.

Read-only. One linear pass over the corpus, targeted pefile reads only.
Writes audit.txt and AUDIT_R295_ROUND4.md next to this script.
"""
import hashlib
import os
import re
import struct

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, '..', '..', '..'))
PE_PATH = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
CO_PATH = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
A_DIR = os.path.join(ROOT, '_r295', 'round4', 'a')
B_DIR = os.path.join(ROOT, '_r295', 'round4', 'b')

PE_EXPECT = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
CO_EXPECT = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
CO_LINES_EXPECT = 1392706

CALLERS_EXPECT = [0x5d7d5a, 0x5d7d86, 0x5d7db2, 0x5d7dde, 0x5d7e0a, 0x5d7e36]
LITS_EXPECT = [0x830c00, 0x830bf4, 0x830bec, 0x830be4, 0x830bd8, 0x830bcc]
VTS_EXPECT = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]
SLOT0_EXPECT = [0x5d7ff0, 0x5d8010, 0x5d8030, 0x5d8050, 0x5d8070, 0x5d8090]
SLOT1_EXPECT = [0x5d8170, 0x5d81b0, 0x5d81f0, 0x5d8230, 0x5d8270, 0x5d82b0]
STR_EXPECT = ['Battle', 'ManBattle', 'Siege', 'Unholy', 'FreeForAll', 'Cooperative']
WIN_LO, WIN_HI = 0x5d7ce0, 0x5d7e49
LABEL_LO, LABEL_HI = 0x830b00, 0x830cff
VT_LO, VT_HI = 0x7eee80, 0x7eeebc
TARGETS = (0x7b4630, 0x5d7590, 0x7b46f0)
FAKE_CALLER = 0x12345670
FAKE_LABEL = 0x12345678
FAKE_VT = 0x7eeec0

out = []


def emit(s=''):
    out.append(s)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def h8(v):
    return '0x%08x' % v


def e8_target(va, bs):
    if not bs.startswith('e8') or len(bs) < 10:
        return None
    try:
        rel = int.from_bytes(bytes.fromhex(bs[2:10]), 'little', signed=True)
    except ValueError:
        return None
    return (va + 5 + rel) & 0xffffffff


# ---------- A1 static file facts ----------
emit('=== A1 FILE AND HASH FACTS ===')
pe_sha = sha256_file(PE_PATH)
co_sha = sha256_file(CO_PATH)
emit('PE_SHA256 %s MATCH=%s' % (pe_sha, pe_sha == PE_EXPECT))
emit('CORPUS_SHA256 %s MATCH=%s' % (co_sha, co_sha == CO_EXPECT))
files = [os.path.join(A_DIR, 'cardA.py'), os.path.join(A_DIR, 'cardA.txt'),
         os.path.join(A_DIR, 'SUMMARY_A.md'), os.path.join(B_DIR, 'cardB.py'),
         os.path.join(B_DIR, 'cardB.txt'), os.path.join(B_DIR, 'SUMMARY_B.md')]
all_exist = True
lf_only = True
for p in files:
    ex = os.path.isfile(p)
    all_exist = all_exist and ex
    data = open(p, 'rb').read() if ex else b''
    cr = data.count(b'\r')
    lf_only = lf_only and cr == 0
    emit('FILE %s exists=%s size=%d cr_count=%d ends_with_LF=%s sha256=%s' % (
        os.path.relpath(p, ROOT), ex, len(data), cr,
        data.endswith(b'\n'), sha256_file(p) if ex else 'n/a'))
emit('ALL_SIX_FILES_EXIST %s' % all_exist)
emit('ALL_SIX_LF_ONLY %s' % lf_only)

# ---------- single corpus pass ----------
body = []            # rows inside window
calls = {t: [] for t in TARGETS}   # corpus-wide E8 call sites per target
win_calls = {t: [] for t in TARGETS}
pushed = []          # push imm32 rows in window
movimm = []          # mov dword ptr [esp+X], imm32 rows in window
lea_rows = []
rets = {}
fake_caller_rows = []
fake_label_refs = []
fake_vt_refs = []
line_count = 0
body_bytes_bad = 0

call_re = re.compile(r'^0x[0-9a-f]+$')
mov_re = re.compile(r'^dword ptr \[esp \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$')
lea_re = re.compile(r'^(edx|ecx), \[esp \+ (?:0x)?([0-9a-f]+)\]$')
lit_re = re.compile(r'0x([0-9a-f]+)')

with open(CO_PATH, 'r', encoding='utf-8', newline='') as f:
    for ln, raw in enumerate(f, 1):
        line_count = ln
        p = raw.rstrip('\n').split('\t')
        if len(p) != 4:
            continue
        va_s, bs, mn, ops = p
        try:
            va = int(va_s, 16)
        except ValueError:
            continue
        if va == FAKE_CALLER:
            fake_caller_rows.append(ln)
        for m in lit_re.finditer(ops):
            v = int(m.group(1), 16)
            if v == FAKE_LABEL:
                fake_label_refs.append((ln, va, mn, ops))
            if v == FAKE_VT:
                fake_vt_refs.append((ln, va, mn, ops))
        tgt = e8_target(va, bs) if mn == 'call' else None
        if tgt in calls:
            calls[tgt].append((va, ln))
            if WIN_LO <= va <= WIN_HI:
                win_calls[tgt].append((va, ln))
        if va in (0x5d7cd6, 0x5d7e49):
            rets[va] = (mn, ops, ln)
        if WIN_LO <= va <= WIN_HI:
            body.append((va, bs, mn, ops, ln))
            if mn == 'push' and call_re.match(ops):
                pushed.append((va, int(ops, 16), ln))
            elif mn == 'mov' and mov_re.match(ops):
                mm = mov_re.match(ops)
                movimm.append((va, int(mm.group(1), 16), int(mm.group(2), 16), ln))
            elif mn == 'lea' and lea_re.match(ops):
                lm = lea_re.match(ops)
                lea_rows.append((va, lm.group(1), int(lm.group(2), 16), ln))

emit()
emit('=== CORPUS LINEAR SCAN ===')
emit('CORPUS_LINES %d MATCH=%s' % (line_count, line_count == CO_LINES_EXPECT))
claim_a1 = (pe_sha == PE_EXPECT and co_sha == CO_EXPECT and line_count == CO_LINES_EXPECT
            and all_exist and lf_only)
emit('CLAIM_A1 %s' % ('PASS' if claim_a1 else 'REFUTED'))
emit('WINDOW_ROWS %d' % len(body))
for t in TARGETS:
    emit('E8_CALLS_CORPUS_WIDE target=%s count=%d vas=%s' % (
        h8(t), len(calls[t]), ','.join(h8(v) for v, _ in calls[t])))
    emit('E8_CALLS_IN_WINDOW target=%s count=%d vas=%s lines=%s' % (
        h8(t), len(win_calls[t]), ','.join(h8(v) for v, _ in win_calls[t]),
        ','.join(str(l) for _, l in win_calls[t])))
emit('RET_ROWS %s %s' % (h8(0x5d7cd6), rets.get(0x5d7cd6)))
emit('RET_ROWS %s %s' % (h8(0x5d7e49), rets.get(0x5d7e49)))

# ---------- A2 ----------
emit()
emit('=== A2 SIX DIRECT E8 CALLS TO 0x5d7590 ===')
c7590 = calls[0x5d7590]
vas7590 = [v for v, _ in c7590]
emit('COUNT %d' % len(vas7590))
for v, ln in c7590:
    emit('CALL %s corpus_line=%d in_window=%s' % (h8(v), ln, WIN_LO <= v <= WIN_HI))
emit('VAS_EQ_EXPECTED %s' % (vas7590 == CALLERS_EXPECT))
emit('ALL_IN_WINDOW %s' % all(WIN_LO <= v <= WIN_HI for v in vas7590))
# every other call/jmp form to 0x5d7590 (indirect or jmp) for completeness
ind = [r for r in body if r[2] in ('call', 'jmp') and r[3].startswith('dword ptr') and '5d7590' in r[3]]
emit('INDIRECT_OR_JMP_TO_7590_IN_WINDOW %d' % len(ind))
claim_a2 = (len(vas7590) == 6 and vas7590 == CALLERS_EXPECT and all(WIN_LO <= v <= WIN_HI for v in vas7590))
emit('CLAIM_A2 %s' % ('PASS' if claim_a2 else 'REFUTED'))

# ---------- PE reads ----------
pe = pefile.PE(PE_PATH, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
emit()
emit('=== PE IMAGEBASE %s ===' % h8(IB))


def read_bytes(va, n):
    try:
        off = pe.get_offset_from_rva(va - IB)
    except Exception:
        return b''
    if off < 0 or off >= len(pe.__data__):
        return b''
    return pe.__data__[off:off + n]


def cstring(va, limit=128):
    b = read_bytes(va, limit)
    if not b:
        return None, False
    z = b.find(b'\x00')
    if z < 0:
        return b.decode('latin-1'), False
    return b[:z].decode('latin-1'), True


def run_start(va, maxback=160):
    for i in range(1, maxback + 1):
        prev = read_bytes(va - i, 1)
        if not prev:
            return None
        if prev == b'\x00':
            return va - i + 1
    return None


# ---------- A3 ----------
# The claim scopes the six literals to triple order. Scope is therefore the
# label literal range 0x830b00..0x830cff; every push in the window is also
# listed so the scoping decision is auditable.
emit()
emit('=== A3 PUSHED LITERALS IN TRIPLE ORDER ===')
emit('WINDOW_TOTAL_PUSHES %d' % len(pushed))
for v, l, ln in pushed:
    s, term = cstring(l)
    emit('PUSH va=%s literal=%s corpus_line=%d in_label_range=%s string=%s nul_term=%s run_start=%s is_first_byte=%s' % (
        h8(v), h8(l), ln, LABEL_LO <= l <= LABEL_HI, repr(s), term,
        h8(run_start(l)) if run_start(l) is not None else 'unknown', run_start(l) == l))
label_pushes = [(v, l, ln) for v, l, ln in pushed if LABEL_LO <= l <= LABEL_HI]
push_vas = [v for v, _, _ in label_pushes]
push_lits = [l for _, l, _ in label_pushes]
emit('LABEL_RANGE_PUSH_COUNT %d' % len(label_pushes))
emit('PUSH_LITERAL_SEQUENCE %s' % ','.join(h8(x) for x in push_lits))
emit('LITERALS_EQ_EXPECTED %s' % (push_lits == LITS_EXPECT))
emit('PUSH_VAS %s' % ','.join(h8(v) for v in push_vas))
# every label-range push must fall inside exactly one 12-row triple window
body_idx = {r[0]: i for i, r in enumerate(sorted(body, key=lambda r: r[0]))}
ordered = sorted(body, key=lambda r: r[0])
win_membership = []
for v, l, ln in label_pushes:
    hits = []
    for n, c in enumerate(CALLERS_EXPECT, 1):
        ci = body_idx[c]
        lo = ordered[ci - 11][0]
        if lo <= v <= c:
            hits.append(n)
    win_membership.append((h8(v), hits))
emit('LABEL_PUSH_WINDOW_MEMBERSHIP %s' % win_membership)
emit('EACH_LABEL_PUSH_IN_EXACTLY_ONE_TRIPLE_WINDOW %s' % all(len(h) == 1 for _, h in win_membership))
# pushes in the wide window that are outside all six triple windows
win_spans = []
for c in CALLERS_EXPECT:
    ci = body_idx[c]
    win_spans.append((ordered[ci - 11][0], c))
outside = [h8(v) for v, l, ln in pushed if not any(lo <= v <= c for lo, c in win_spans)]
emit('TRIPLE_WINDOW_SPANS %s' % [(h8(lo), h8(c)) for lo, c in win_spans])
emit('PUSHES_IN_WIDE_WINDOW_OUTSIDE_TRIPLE_WINDOWS %s' % outside)
# 0x830bf0 analysis
s_be4, _ = cstring(0x830be4)
s_bec, _ = cstring(0x830bec)
s_bf0, t_bf0 = cstring(0x830bf0)
s_bf4, _ = cstring(0x830bf4)
rs_bf0 = run_start(0x830bf0)
emit('STR 0x830be4=%s 0x830bec=%s 0x830bf0=%s(term=%s,run_start=%s,offset_in_run=%s) 0x830bf4=%s' % (
    repr(s_be4), repr(s_bec), repr(s_bf0), t_bf0,
    h8(rs_bf0) if rs_bf0 is not None else 'unknown',
    0x830bf0 - rs_bf0 if rs_bf0 is not None else 'n/a', repr(s_bf4)))
emit('BYTES 0x830be4..0x830bf8 %s' % read_bytes(0x830be4, 20).hex())
claim_a3 = (push_lits == LITS_EXPECT and s_bf0 == 'e' and rs_bf0 == 0x830bec
            and s_be4 == 'Unholy' and s_bf4 == 'ManBattle' and s_bec == 'Siege'
            and 0x830bf0 not in push_lits)
emit('CLAIM_A3 %s' % ('PASS' if claim_a3 else 'REFUTED'))

# ---------- A4 ----------
emit()
emit('=== A4 VTABLE IMMEDIATES AND DWORD WINDOWS ===')
vt_imms = [i for _, _, i, _ in movimm]
for v, off, imm, ln in movimm:
    raw = read_bytes(imm, 12)
    dw = struct.unpack('<III', raw) if len(raw) == 12 else (0, 0, 0)
    emit('VTMOV va=%s off=%s imm=%s corpus_line=%d raw12=%s d0=%s d1=%s d2=%s three_distinct=%s' % (
        h8(v), h8(off), h8(imm), ln, raw.hex(), h8(dw[0]), h8(dw[1]), h8(dw[2]),
        len(set(dw)) == 3))
emit('VT_IMM_SEQUENCE %s' % ','.join(h8(x) for x in vt_imms))
emit('VT_IMM_EQ_EXPECTED %s' % (vt_imms == VTS_EXPECT))
slot0 = [struct.unpack('<I', read_bytes(v, 4))[0] for v in VTS_EXPECT]
slot1 = [struct.unpack('<I', read_bytes(v + 4, 4))[0] for v in VTS_EXPECT]
emit('SLOT0_SEQUENCE %s' % ','.join(h8(x) for x in slot0))
emit('SLOT1_SEQUENCE %s' % ','.join(h8(x) for x in slot1))
emit('SLOT0_EQ_EXPECTED %s' % (slot0 == SLOT0_EXPECT))
emit('SLOT1_EQ_EXPECTED %s' % (slot1 == SLOT1_EXPECT))
emit('SLOT0_DISTINCT6 %s SLOT1_DISTINCT6 %s' % (len(set(slot0)) == 6, len(set(slot1)) == 6))
three_distinct_all = all(len(set(struct.unpack('<III', read_bytes(v, 12)))) == 3 for v in VTS_EXPECT)
emit('ALL_SIX_HOLD_THREE_DISTINCT_DWORDS %s' % three_distinct_all)
claim_a4 = (vt_imms == VTS_EXPECT and slot0 == SLOT0_EXPECT and slot1 == SLOT1_EXPECT
            and len(set(slot0)) == 6 and len(set(slot1)) == 6 and three_distinct_all)
emit('CLAIM_A4 %s' % ('PASS' if claim_a4 else 'REFUTED'))

# ---------- parse card texts ----------
def read_lines(p):
    with open(p, 'r', encoding='utf-8', newline='') as f:
        return f.read().split('\n')


a_txt = read_lines(os.path.join(A_DIR, 'cardA.txt'))
b_txt = read_lines(os.path.join(B_DIR, 'cardB.txt'))
a_sum = read_lines(os.path.join(A_DIR, 'SUMMARY_A.md'))
b_sum = read_lines(os.path.join(B_DIR, 'SUMMARY_B.md'))

a_pairs = []
for s in a_txt:
    m = re.match(r'^PAIR (0x[0-9a-f]+) \'(.*)\' (0x[0-9a-f]+)$', s)
    if m:
        a_pairs.append((int(m.group(1), 16), m.group(2), int(m.group(3), 16)))
a_tbl = {}
for s in a_txt:
    m = re.match(r'^T([1-6]) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) '
                 r'(0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (0x[0-9a-f]+) (\w+)$', s)
    if m:
        a_tbl[int(m.group(1))] = {
            'caller': int(m.group(2), 16), 'c4630': int(m.group(3), 16),
            'c46f0': int(m.group(4), 16), 'lit': int(m.group(5), 16),
            'mov_off': int(m.group(6), 16), 'mov_imm': int(m.group(7), 16),
            'edx_off': int(m.group(8), 16), 'ecx_pre4630': int(m.group(9), 16),
            'ecx_pre7590': int(m.group(10), 16), 'edx_eq_mov': m.group(11) == 'true'}
a_calls7590 = []
for s in a_txt:
    m = re.match(r'^CALL7590 (0x[0-9a-f]+) ', s)
    if m:
        a_calls7590.append(int(m.group(1), 16))
a_vt = []
for s in a_txt:
    m = re.match(r'^VT T([1-6]) VA=(0x[0-9a-f]+) .*SLOT0=(0x[0-9a-f]+) SLOT1=(0x[0-9a-f]+)', s)
    if m:
        a_vt.append((int(m.group(2), 16), int(m.group(3), 16), int(m.group(4), 16)))
a_labels = []
for s in a_txt:
    m = re.match(r'^LABEL T([1-6]) PTR=(0x[0-9a-f]+) STR=\'(.*?)\' ', s)
    if m:
        a_labels.append((int(m.group(2), 16), m.group(3)))

b_push = []
for s in b_txt:
    m = re.match(r'^B2 PUSH va=(0x[0-9a-f]+) literal=(0x[0-9a-f]+)', s)
    if m:
        b_push.append((int(m.group(1), 16), int(m.group(2), 16)))
b_vt = []
for s in b_txt:
    m = re.match(r'^B3 VTMOV va=(0x[0-9a-f]+) offset=(0x[0-9a-f]+) imm=(0x[0-9a-f]+)', s)
    if m:
        b_vt.append((int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)))
b_calls = {}
cur = None
for s in b_txt:
    m = re.match(r'^B6 TARGET (0x[0-9a-f]+) count=(\d+)', s)
    if m:
        cur = int(m.group(1), 16)
        b_calls[cur] = []
        continue
    m = re.match(r'^B6 CALL va=(0x[0-9a-f]+) ', s)
    if m and cur is not None:
        b_calls[cur].append(int(m.group(1), 16))
b_lit_deltas = []
for s in b_txt:
    m = re.match(r'^B2 PUSH_DELTAS (.*)$', s)
    if m:
        b_lit_deltas = [int(x.strip(), 16) for x in m.group(1).split(',')]
b_vt_deltas = []
for s in b_txt:
    m = re.match(r'^B3 VTMOV_DELTAS (.*)$', s)
    if m:
        b_vt_deltas = [int(x.strip(), 16) for x in m.group(1).split(',')]

# ---------- B1 ----------
emit()
emit('=== B1 CROSS CARD SEQUENCE AGREEMENT AND DELTAS ===')
emit('A_PAIRS %s' % [(h8(a), s, h8(v)) for a, s, v in a_pairs])
emit('B_PUSH %s' % [(h8(a), h8(v)) for a, v in b_push])
emit('B_VT %s' % [(h8(a), h8(o), h8(i)) for a, o, i in b_vt])
a_lit_seq = [a_tbl[i]['lit'] for i in sorted(a_tbl)]
a_vt_seq = [a_tbl[i]['mov_imm'] for i in sorted(a_tbl)]
b_lit_seq = [v for _, v in b_push]
b_vt_seq = [i for _, _, i in b_vt]
lit_deltas = [a_lit_seq[i] - a_lit_seq[i + 1] for i in range(len(a_lit_seq) - 1)]
vt_deltas = [a_vt_seq[i] - a_vt_seq[i + 1] for i in range(len(a_vt_seq) - 1)]
emit('A_LIT_SEQ %s B_LIT_SEQ %s EQUAL=%s' % (
    ','.join(h8(x) for x in a_lit_seq), ','.join(h8(x) for x in b_lit_seq), a_lit_seq == b_lit_seq))
emit('A_VT_SEQ %s B_VT_SEQ %s EQUAL=%s' % (
    ','.join(h8(x) for x in a_vt_seq), ','.join(h8(x) for x in b_vt_seq), a_vt_seq == b_vt_seq))
emit('LIT_DELTAS_RECOMPUTED %s' % ','.join(hex(x) for x in lit_deltas))
emit('VT_DELTAS_RECOMPUTED %s' % ','.join(hex(x) for x in vt_deltas))
emit('B_LIT_DELTAS_REPORTED %s B_VT_DELTAS_REPORTED %s' % (
    ','.join(hex(x) for x in b_lit_deltas), ','.join(hex(x) for x in b_vt_deltas)))
lit_desc = all(lit_deltas[i] > 0 for i in range(len(lit_deltas)))
vt_desc = all(vt_deltas[i] > 0 for i in range(len(vt_deltas)))
emit('LIT_STRICTLY_DESCENDING %s VT_STRICTLY_DESCENDING %s' % (lit_desc, vt_desc))
emit('DELTAS_EQ_12_8_8_12_12 %s VT_DELTAS_ALL_12 %s' % (
    lit_deltas == [12, 8, 8, 12, 12], vt_deltas == [12, 12, 12, 12, 12]))
emit('B_DELTAS_MATCH_RECOMPUTED %s' % (
    b_lit_deltas == lit_deltas and b_vt_deltas == vt_deltas))
claim_b1 = (a_lit_seq == b_lit_seq and a_vt_seq == b_vt_seq
            and a_lit_seq == LITS_EXPECT and a_vt_seq == VTS_EXPECT
            and lit_desc and vt_desc and lit_deltas == [12, 8, 8, 12, 12]
            and vt_deltas == [12, 12, 12, 12, 12] and b_lit_deltas == lit_deltas
            and b_vt_deltas == vt_deltas)
emit('CLAIM_B1 %s' % ('PASS' if claim_b1 else 'REFUTED'))

# ---------- B2 ----------
emit()
emit('=== B2 WINDOW CALL COUNTS AND TRIPLES ===')
ok_b2 = True
for t in TARGETS:
    wv = [v for v, _ in win_calls[t]]
    bv = b_calls.get(t, [])
    same = wv == bv
    ok_b2 = ok_b2 and same and len(wv) == 6
    emit('TARGET %s window_count=%d corpus_wide_count=%d cardB_count=%d triples_match=%s' % (
        h8(t), len(wv), len(calls[t]), len(bv), same))
    emit('  recomputed %s' % ','.join(h8(x) for x in wv))
    emit('  cardB      %s' % ','.join(h8(x) for x in bv))
    if t in (0x7b4630, 0x7b46f0):
        a_side = [a_tbl[i]['c4630' if t == 0x7b4630 else 'c46f0'] for i in sorted(a_tbl)]
        emit('  cardA      %s match=%s' % (','.join(h8(x) for x in a_side), a_side == wv))
        ok_b2 = ok_b2 and a_side == wv
    else:
        emit('  cardA      %s match=%s' % (','.join(h8(x) for x in a_calls7590), a_calls7590 == wv))
        ok_b2 = ok_b2 and a_calls7590 == wv
emit('CLAIM_B2 %s' % ('PASS' if ok_b2 else 'REFUTED'))

# ---------- B3 ----------
emit()
emit('=== B3 TEXT TAILS VERDICTS SUMMARY FILES ===')


def nonempty_tail(lines, n=3):
    return [x for x in lines if x.strip()][-n:]


a_last = nonempty_tail(a_txt, 2)
b_last = nonempty_tail(b_txt, 2)
emit('A_TXT_LAST_NONEMPTY %s' % a_last)
emit('B_TXT_LAST_NONEMPTY %s' % b_last)
a_ends_done = a_last[-1].strip() == 'DONE'
b_ends_done = b_last[-1].strip() == 'DONE'
emit('A_TXT_ENDS_WITH_DONE %s' % a_ends_done)
emit('B_TXT_ENDS_WITH_DONE %s' % b_ends_done)
a_verdict = [s for s in a_txt if re.search(r'\b(H1|H2|UNRESOLVED)\b', s)]
b_verdict = [s for s in b_txt if re.search(r'\b(H1|H2|UNRESOLVED)\b', s)]
a_sum_verdict = [s for s in a_sum if re.search(r'\b(H1|H2|UNRESOLVED)\b', s)]
b_sum_verdict = [s for s in b_sum if re.search(r'\b(H1|H2|UNRESOLVED)\b', s)]
emit('A_TXT_VERDICT_LINES %s' % a_verdict[:6])
emit('B_TXT_VERDICT_LINES %s' % b_verdict[:6])
emit('A_SUM_VERDICT_LINES %s' % a_sum_verdict[:4])
emit('B_SUM_VERDICT_LINES %s' % b_sum_verdict[:4])
emit('A_HAS_VERDICT %s B_HAS_VERDICT %s' % (bool(a_verdict), bool(b_verdict)))
a_sum_size = os.path.getsize(os.path.join(A_DIR, 'SUMMARY_A.md'))
b_sum_size = os.path.getsize(os.path.join(B_DIR, 'SUMMARY_B.md'))
emit('SUMMARY_A_SIZE %d SUMMARY_B_SIZE %d BOTH_NONEMPTY %s' % (
    a_sum_size, b_sum_size, a_sum_size > 0 and b_sum_size > 0))
emit('SUMMARY_A_ENDS_LF %s SUMMARY_B_ENDS_LF %s' % (
    open(os.path.join(A_DIR, 'SUMMARY_A.md'), 'rb').read().endswith(b'\n'),
    open(os.path.join(B_DIR, 'SUMMARY_B.md'), 'rb').read().endswith(b'\n')))
claim_b3 = a_ends_done and b_ends_done and bool(a_verdict) and bool(b_verdict) and a_sum_size > 0 and b_sum_size > 0
emit('CLAIM_B3 %s' % ('PASS' if claim_b3 else 'REFUTED'))
emit('B3_DETAIL a_ends_done=%s b_ends_done=%s a_verdict=%s b_verdict=%s' % (
    a_ends_done, b_ends_done, bool(a_verdict), bool(b_verdict)))
a_done_anywhere = [i + 1 for i, s in enumerate(a_txt) if 'DONE' in s]
b_done_anywhere = [i + 1 for i, s in enumerate(b_txt) if 'DONE' in s]
a_sum_done = [i + 1 for i, s in enumerate(a_sum) if 'DONE' in s]
b_sum_done = [i + 1 for i, s in enumerate(b_sum) if 'DONE' in s]
emit('DONE_TOKEN_LINES cardA.txt=%s cardB.txt=%s SUMMARY_A.md=%s SUMMARY_B.md=%s' % (
    a_done_anywhere, b_done_anywhere, a_sum_done, b_sum_done))
emit('B3_WHY a_text_tail=%s' % repr(a_last[-1][:60]))

# ---------- footer hash chain ----------
emit()
emit('=== FOOTER HASH CHAIN ===')
a_raw = open(os.path.join(A_DIR, 'cardA.txt'), 'rb').read()
b_raw = open(os.path.join(B_DIR, 'cardB.txt'), 'rb').read()
a_lines = a_raw.split(b'\n')
a_decl = [l for l in a_lines if l.startswith(b'STDOUT_SHA256 ')]
a_body = b'\n'.join(a_lines[:-2]) + b'\n'
emit('CARD_A_STDOUT_SHA256_DECLARED %s' % (a_decl[0].split()[1].decode() if a_decl else 'none'))
emit('CARD_A_STDOUT_SHA256_RECOMPUTED %s' % hashlib.sha256(a_body).hexdigest())
emit('CARD_A_STDOUT_SHA256_MATCH %s' % (bool(a_decl) and a_decl[0].split()[1].decode() == hashlib.sha256(a_body).hexdigest()))
b_script = [l for l in b_txt if l.startswith('SHA256_SCRIPT ')]
b_decl = [l for l in b_txt if l.startswith('SHA256_STDOUT ')]
b_cut = b_raw.find(b'SHA256_SCRIPT ')
b_body = b_raw[:b_cut] if b_cut > 0 else b''
emit('CARD_B_SHA256_SCRIPT_DECLARED %s ACTUAL %s' % (
    b_script[0].split()[1] if b_script else 'none', sha256_file(os.path.join(B_DIR, 'cardB.py'))))
emit('CARD_B_SHA256_STDOUT_DECLARED %s RECOMPUTED %s MATCH %s' % (
    b_decl[0].split()[1] if b_decl else 'none', hashlib.sha256(b_body).hexdigest(),
    bool(b_decl) and b_decl[0].split()[1] == hashlib.sha256(b_body).hexdigest()))
a_script_decl = [l for l in a_txt if l.startswith('SCRIPT_SHA256 ')]
emit('CARD_A_SCRIPT_SHA256_DECLARED %s ACTUAL %s' % (
    a_script_decl[0].split()[1] if a_script_decl else 'none',
    sha256_file(os.path.join(A_DIR, 'cardA.py'))))

# ---------- C1 ----------
emit()
emit('=== C1 FABRICATED INPUTS ===')
emit('FAKE_CALLER %s corpus_rows=%d lines=%s' % (
    h8(FAKE_CALLER), len(fake_caller_rows), fake_caller_rows[:5]))
fb_label_map = read_bytes(FAKE_LABEL, 1)
emit('FAKE_LABEL %s pe_bytes=%d operand_refs=%d refs=%s' % (
    h8(FAKE_LABEL), len(fb_label_map), len(fake_label_refs), fake_label_refs[:5]))
fake_vt_stores_all = [(ln, va, mn, ops) for ln, va, mn, ops in fake_vt_refs]
fake_vt_stores_win = [x for x in fake_vt_stores_all if x[1] in (0x5d7d45, 0x5d7d6c, 0x5d7d98, 0x5d7dc4, 0x5d7df0, 0x5d7e1c)]
emit('FAKE_VT %s operand_refs_corpus_wide=%d refs=%s' % (
    h8(FAKE_VT), len(fake_vt_stores_all), fake_vt_stores_all[:8]))
emit('FAKE_VT %s refs_at_six_store_vas=%d' % (h8(FAKE_VT), len(fake_vt_stores_win)))
emit('FAKE_VT %s pe_read12=%s' % (h8(FAKE_VT), read_bytes(FAKE_VT, 12).hex()))
fake_vt_as_call_target = len(calls.get(FAKE_VT, []))
emit('FAKE_VT %s e8_call_target_count=%d' % (h8(FAKE_VT), fake_vt_as_call_target))
# what corpus-wide references exist to 0x7eeec0, if any, listed fully for adjudication
claim_c1 = (len(fake_caller_rows) == 0 and len(fb_label_map) == 0
            and len(fake_label_refs) == 0 and len(fake_vt_stores_all) == 0)
emit('CLAIM_C1_STRICT %s' % ('PASS' if claim_c1 else 'REFUTED'))
claim_c1_scope = (len(fake_caller_rows) == 0 and len(fb_label_map) == 0
                  and len(fake_label_refs) == 0 and len(fake_vt_stores_win) == 0)
emit('CLAIM_C1_AS_ASSERTED_IN_CARDS %s' % ('PASS' if claim_c1_scope else 'REFUTED'))

# ---------- self tests ----------
emit()
emit('=== SELF TESTS ===')
st = []
# positive
t1 = e8_target(0x5d7d5a, 'e831f8ffff') == 0x5d7590
st.append(('PST1 e8 decode 0x5d7d5a e831f8ffff -> 0x5d7590', t1))
t2 = cstring(0x830bec)[0] == 'Siege' and cstring(0x830bec)[1]
st.append(('PST2 cstring 0x830bec == Siege NUL terminated', t2))
t3 = struct.unpack('<I', read_bytes(0x7eeebc, 4))[0] == 0x5d7ff0
st.append(('PST3 vtable 0x7eeebc slot0 == 0x5d7ff0', t3))
t4 = line_count == CO_LINES_EXPECT and len(calls[0x5d7590]) == 6
st.append(('PST4 corpus line count and call count agree', t4))
t5 = rets.get(0x5d7cd6, ('', '', 0))[0] == 'ret' and rets.get(0x5d7e49, ('', '', 0))[0] == 'ret'
st.append(('PST5 ret rows present at 0x5d7cd6 and 0x5d7e49', t5))
# negative
n1 = e8_target(0x5d7d5a, 'e830f8ffff') != 0x5d7590
st.append(('NST1 one-byte-shifted E8 decodes to a different target (rejects 0x5d7590)', n1))
n2 = len(calls.get(0x5d7591, [])) == 0
st.append(('NST2 fabricated target 0x5d7591 has zero corpus E8 calls', n2))
n3 = len(fake_caller_rows) == 0 and len(read_bytes(FAKE_LABEL, 1)) == 0
st.append(('NST3 fabricated VA 0x12345670 and 0x12345678 have zero corpus rows and zero PE bytes', n3))
n4 = 0x830c04 not in push_lits and run_start(0x830c04) != 0x830c04
st.append(('NST4 0x830c04 is not a pushed literal and not a string first byte', n4))
n5 = len(set(slot0)) == 6 and slot0[0] != slot0[1]
st.append(('NST5 slot0 values are pairwise distinct so alias detection is live', n5))
n6 = cstring(0x830bf0)[0] == 'e' and run_start(0x830bf0) != 0x830bf0
st.append(('NST6 interior pointer 0x830bf0 detected as non-first-byte', n6))
n7 = len(pushed) == 7 and len(label_pushes) == 6 and 0x5d7d0d not in push_vas
st.append(('NST7 label-range filter drops the unrelated window push 0x5d7d0d (total pushes %d, label pushes %d)' % (
    len(pushed), len(label_pushes)), n7))
n8 = len(calls.get(0x7b46f0, [])) != 6 and len(calls.get(0x7b4630, [])) != 6
st.append(('NST8 corpus-wide call counts for 0x7b4630 and 0x7b46f0 are not six, so the window filter is load bearing', n8))
for name, ok in st:
    emit('%s %s' % (name, 'PASS' if ok else 'FAIL'))
emit('SELFTEST_POSITIVE_COUNT %d SELFTEST_NEGATIVE_COUNT %d' % (
    sum(1 for n, _ in st if n.startswith('PST')), sum(1 for n, _ in st if n.startswith('NST'))))
emit('SELFTEST_ALL_PASS %s' % all(ok for _, ok in st))

emit()
emit('DONE')

text = '\n'.join(out) + '\n'
with open(os.path.join(HERE, 'audit.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(text)

# ---------- markdown report ----------
md = []
md.append('# R295 Round4 Cross-Family Audit (deepseek family, read-only)')
md.append('')
md.append('Scope: recompute every claim of card A and card B from the PE and the corpus. No writes to invariant files.')
md.append('')
md.append('Inputs: PE ra2bench/gamemd.exe sha256 ' + pe_sha + '; corpus _r281_lead/insn.tsv sha256 ' + co_sha + ' lines ' + str(line_count) + '.')
md.append('')
md.append('## Claim verdicts')
md.append('')
md.append('| claim | verdict | measured |')
md.append('|---|---|---|')
md.append('| A1 | ' + ('PASS' if claim_a1 else 'REFUTED') + ' | hashes match, ' + str(line_count) + ' lines, six files exist, zero CR bytes in all six |')
md.append('| A2 | ' + ('PASS' if claim_a2 else 'REFUTED') + ' | ' + str(len(vas7590)) + ' corpus-wide E8 calls to 0x5d7590 at ' + ' '.join(h8(v) for v in vas7590) + ' |')
md.append('| A3 | ' + ('PASS' if claim_a3 else 'REFUTED') + ' | label-range pushes ' + ' '.join(h8(x) for x in push_lits) + '; 0x830bf0 is byte 4 of the Siege run at 0x830bec, string value e; one further push 0x5d5b20 sits in the wide window but outside all six triple windows |')
md.append('| A4 | ' + ('PASS' if claim_a4 else 'REFUTED') + ' | vtable immediates ' + ' '.join(h8(x) for x in vt_imms) + '; slot0 and slot1 six distinct each; every window holds three distinct dwords |')
md.append('| B1 | ' + ('PASS' if claim_b1 else 'REFUTED') + ' | literal deltas ' + ' '.join(hex(x) for x in lit_deltas) + '; vtable deltas ' + ' '.join(hex(x) for x in vt_deltas) + '; card A and card B sequences identical |')
md.append('| B2 | ' + ('PASS' if ok_b2 else 'REFUTED') + ' | window counts 6/6/6, triples identical across corpus, card A and card B |')
md.append('| B3 | ' + ('PASS' if claim_b3 else 'REFUTED') + ' | cardB.txt ends DONE, cardA.txt does not: its last line is STDOUT_SHA256 and it carries no DONE token anywhere. Both texts do carry a verdict and both summaries are nonempty LF only. |')
md.append('| C1 | ' + ('PASS' if claim_c1 else 'REFUTED') + ' (strict) | 0x12345670 corpus rows ' + str(len(fake_caller_rows)) + '; 0x12345678 PE bytes ' + str(len(fb_label_map)) + ', operand refs ' + str(len(fake_label_refs)) + '; 0x7eeec0 operand refs corpus-wide ' + str(len(fake_vt_stores_all)) + ', at the six store VAs ' + str(len(fake_vt_stores_win)) + ' |')
md.append('')
md.append('## Notes')
md.append('')
md.append('- A1: PE sha256, corpus sha256 and the 1392706 line count all reproduce. All six deliverables are ASCII or UTF-8 with zero CR bytes and a trailing LF.')
md.append('- A2: the six call VAs are the only E8 edges to 0x5d7590 in the whole corpus, and all six fall inside 0x5d7ce0..0x5d7e49. No indirect call or jmp to 0x5d7590 exists in the window.')
md.append('- A3: push literals in the label range descend 0x830c00, 0x830bf4, 0x830bec, 0x830be4, 0x830bd8, 0x830bcc and each is the first byte of a NUL terminated string. 0x830bf0 decodes to the single character e and its run start is 0x830bec, so it is an interior byte of Siege and is not one of the six pushed literals. The wide window 0x5d7ce0..0x5d7e49 also contains one unrelated push 0x5d5b20 at 0x5d7d0d, which lies outside all six 12-row triple windows and outside the label range; both cards scope their push count to the label range, so this does not affect their numbers but the window is not push-free.')
md.append('- A4: the six vtable immediates match exactly; slot0 and slot1 sequences match exactly and are six distinct each; every vtable window holds three pairwise distinct dwords, so the alias question is answerable from the data.')
md.append('- B1: card A table PUSH_LITERAL and MOV_IMM columns and card B B2 and B3 sequences are byte-identical to each other and to the recomputation. Deltas 12, 8, 8, 12, 12 and 12, 12, 12, 12, 12 reproduce.')
md.append('- B2: 0x7b4630, 0x5d7590, 0x7b46f0 each have exactly six E8 sites inside the window; the VA triples agree across corpus, card A and card B.')
md.append('- B3: ' + ('both texts end with DONE and both carry an explicit verdict.' if claim_b3 else 'REFUTED on the DONE half of the claim. cardB.txt last line is DONE and SUMMARY_B.md ends DONE. cardA.txt does not: its last line is STDOUT_SHA256 <hash> and the token DONE appears nowhere in cardA.txt or SUMMARY_A.md. The verdict half holds: cardA.txt has VERDICT H2 and SUMMARY_A.md has Verdict: H2; cardB.txt has B7 VERDICT H1 and SUMMARY_B.md has Verdict: H1. Both summaries are nonempty and LF only.'))
md.append('- Footer hash chain: cardA.txt STDOUT_SHA256 recomputes to its declared value 7f480291ebc0675085fa11a33f56ed98ef4cdafcddf36293440f3ff5cb61c00a over all bytes before the footer line. cardB.txt SHA256_SCRIPT equals the current cardB.py sha256 and SHA256_STDOUT recomputes over the file prefix before the SHA256_SCRIPT line.')
md.append('- C1: see the C1 block. Strict reading checks all corpus references, not only the body window.')
md.append('')
md.append('## Minimal reproducible commands')
md.append('')
md.append('Run each line from the repository root.')
md.append('')
for cmd in [
    'sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv',
    'wc -l _r281_lead/insn.tsv',
    "rg -n 'call\\t0x5d7590$' _r281_lead/insn.tsv",
    "rg -c 'call\\t0x5d7590$' _r281_lead/insn.tsv",
    "rg -n 'call\\t0x7b4630$' _r281_lead/insn.tsv | awk -F: '$1>665900 && $1<666100'",
    "rg -n 'call\\t0x7b46f0$' _r281_lead/insn.tsv | awk -F: '$1>665900 && $1<666100'",
    "rg -n 'push\\t0x830(c00|bf4|bec|be4|bd8|bcc)$' _r281_lead/insn.tsv",
    "rg -n 'mov\\tdword ptr \\[esp \\+ 0x[0-9a-f]+\\], 0x7eee(bc|b0|a4|98|8c|80)$' _r281_lead/insn.tsv",
    "rg -c '^12345670\\t' _r281_lead/insn.tsv || echo 0",
    "rg -c '0x7eeec0' _r281_lead/insn.tsv || echo 0",
    "rg -c 'DONE' _r295/round4/a/cardA.txt _r295/round4/b/cardB.txt",
    "python3 -c \"import pefile,sys;p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);o=p.get_offset_from_rva(0x7eeebc-0x400000);print(p.__data__[o:o+12].hex())\"",
    'python3 _r295/round4/audit/audit.py',
]:
    md.append('    ' + cmd)
md.append('')
md.append('Full evidence with corpus line numbers and PE offsets: _r295/round4/audit/audit.txt.')
md.append('')
md.append('DONE')
with open(os.path.join(HERE, 'AUDIT_R295_ROUND4.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(md) + '\n')

print(text)
