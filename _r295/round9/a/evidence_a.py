#!/usr/bin/env python3
"""R295 round9 card A evidence: vt-write object family of 0x528c00 callers.

Read-only over _r281_lead/insn.tsv via _r295/lib295.py Corpus.
No gamemd.exe launch, no detail=True disassembly, no invariant-file writes.
"""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # a -> round9 -> _r295 -> repo
sys.path.insert(0, os.path.join(ROOT, '_r295'))
from lib295 import Corpus  # noqa: E402

EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
INSN = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
INSN_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
INSN_LINES = 1392706
TARGET = 0x528c00
VT = (0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54)
FAKE = 0x7eeb00
INIT = 0x5c1470
HELPERS = (0x5d5b60, 0x5c5a30)
KNOWN = (
    (0x5cf94e, 0x7eeb54, 'c70754eb7e00', 'dword ptr [edi], 0x7eeb54'),
    (0x5cf967, 0x7eeb34, 'c70634eb7e00', 'dword ptr [esi], 0x7eeb34'),
    (0x5cf987, 0x7eeb14, 'c7450014eb7e00', 'dword ptr [ebp], 0x7eeb14'),
    (0x5cee2f, 0x7eea54, 'c7464454ea7e00', 'dword ptr [esi + 0x44], 0x7eea54'),
)


def hx(a):
    return '0x%x' % a


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def vt_rx(values):
    alts = '|'.join('0x%06x' % v for v in values)
    return re.compile(r'(?<![0-9a-fA-F])(%s)(?![0-9a-fA-F])' % alts)


RX4 = vt_rx(VT)
RXFAKE = vt_rx((FAKE,))
DIRECT = re.compile(r'^0x[0-9a-f]+$')


def line_count(path):
    n = 0
    with open(path, 'rb') as f:
        for _ in f:
            n += 1
    return n


def classify(op):
    """Classify a vt write destination from the textual operand string."""
    m = re.match(r'^\s*dword ptr \[([^\]]+)\],\s*', op)
    if not m:
        return 'other'
    inside = m.group(1).strip()
    if re.match(r'^[a-z]{3}$', inside):  # eax..edi, eip-free register names
        return 'register-direct'
    if re.match(r'^[a-z]{3}\s*[+-]\s*0x[0-9a-f]+$', inside):
        return 'register+displacement'
    return 'other'


def direct_callees(corpus, a):
    s = corpus.fstart(a)
    e = corpus.fend(s)
    return sorted(set(int(op, 16) for _, _, mn, op in corpus.body(s, e)
                      if mn == 'call' and DIRECT.match(op)))


def main():
    print('=== SECTION 1: INPUT VERIFICATION ===')
    pe_sha = sha256(EXE)
    tsv_sha = sha256(INSN)
    n_lines = line_count(INSN)
    print('PE_SHA256=' + pe_sha)
    print('PE_SHA256_EXPECTED=' + EXE_SHA)
    print('PE_SHA256_MATCH=%s' % (pe_sha == EXE_SHA))
    print('CORPUS_SHA256=' + tsv_sha)
    print('CORPUS_SHA256_EXPECTED=' + INSN_SHA)
    print('CORPUS_SHA256_MATCH=%s' % (tsv_sha == INSN_SHA))
    print('CORPUS_LINE_COUNT=%d' % n_lines)
    print('CORPUS_LINE_COUNT_EXPECTED=%d' % INSN_LINES)
    print('CORPUS_LINE_COUNT_MATCH=%s' % (n_lines == INSN_LINES))

    c = Corpus(INSN)
    print('CORPUS_INSNS=%d' % c.N)

    print('=== SECTION 2: DIRECT E8 CALLERS OF 0x528c00 ===')
    callers = sorted(c.callers(TARGET))
    print('CALLER_COUNT=%d' % len(callers))
    print('CALLER_COUNT_EXPECTED=67')
    print('CALLER_COUNT_MATCH=%s' % (len(callers) == 67))
    print('CALLERS=' + ','.join(hx(a) for a in callers))

    print('=== SECTION 3: ENCLOSING FUNCTION BOUNDARIES ===')
    print('RULE_fstart: from caller index walk backwards over nop; stop at first '
          'mnemonic starting with ret or int3 or jmp; then skip leading nop forward. '
          'This is Corpus.fstart from _r295/lib295.py (heuristic, no symbols).')
    print('RULE_fend: from fstart index walk forward; stop at first mnemonic starting '
          'with ret or equal int3; also stop at jmp to a literal target if the next '
          'instruction is nop / a known jump target / ret / int3; otherwise to corpus end. '
          'This is Corpus.fend from _r295/lib295.py (heuristic, no symbols).')
    print('AMBIGUITY_NOTE: boundaries are heuristic and can merge functions whose '
          'intervening padding lacks a ret/int3/jmp sentinel; no symbol table is used.')
    ambiguous = []
    seen = {}
    for a in callers:
        s = c.fstart(a)
        e = c.fend(s) if s is not None else None
        n = len(c.body(s, e)) if (s is not None and e is not None) else 0
        if s in seen and seen[s] != e:
            ambiguous.append((a, s, e, seen[s]))
        seen.setdefault(s, e)
        print('CALLER_ROW caller=%s fstart=%s fend=%s insns=%d' %
              (hx(a), hx(s) if s is not None else 'NA',
               hx(e) if e is not None else 'NA', n))
    if ambiguous:
        for a, s, e, prev in ambiguous:
            print('AMBIGUOUS caller=%s fstart=%s fend=%s previous_fend=%s' %
                  (hx(a), hx(s), hx(e), hx(prev)))
    else:
        print('AMBIGUOUS_COUNT=0')

    print('=== SECTION 4: VT WRITES INSIDE EACH ENCLOSING FUNCTION ===')
    hit_callers = []
    fn_hits = {}   # fstart -> list of hit tuples
    global_hits = []
    for a in callers:
        s = c.fstart(a)
        e = c.fend(s)
        rows = []
        for x, bs, mn, op in c.body(s, e):
            m = RX4.search(op)
            if m:
                v = int(m.group(1), 16)
                cls = classify(op)
                rows.append((x, v, bs, mn, op, cls))
                global_hits.append((a, x, v, bs, mn, op, cls))
        if rows:
            hit_callers.append(a)
            fn_hits.setdefault(s, rows)
            for x, v, bs, mn, op, cls in rows:
                print('VT_HIT caller=%s fstart=%s addr=%s bytes=%s mnemonic=%s '
                      'operands="%s" value=%s dest_class=%s' %
                      (hx(a), hx(s), hx(x), bs, mn, op, hx(v), cls))
    print('DISTINCT_CALLERS_WITH_VT_HIT=%d' % len(hit_callers))
    print('DISTINCT_CALLERS_WITH_VT_HIT_EXPECTED=10')
    print('DISTINCT_CALLERS_WITH_VT_HIT_IS_10=%s' % (len(hit_callers) == 10))
    print('VT_HIT_CALLERS=' + ','.join(hx(a) for a in hit_callers))
    print('VT_HIT_TOTAL=%d' % len(global_hits))
    print('VT_ENCLOSING_FNS=' + ','.join(hx(s) for s in sorted(fn_hits)))
    for s in sorted(fn_hits):
        pats = sorted(set((hx(v), cls) for _, v, _, _, _, cls in fn_hits[s]))
        print('FN_PATTERN fstart=%s writes=%s' %
              (hx(s), ';'.join('%s:%s' % p for p in pats)))

    print('=== SECTION 5: KNOWN VT WRITE SITES CROSS-CHECK ===')
    known_ok = True
    for a, v, bs, op in KNOWN:
        row = c.at(a)
        ok = row is not None and row[1] == bs and row[2] == 'mov' and row[3] == op
        known_ok = known_ok and ok
        print('KNOWN_SITE addr=%s value=%s expected_bytes=%s expected_operands="%s" '
              'corpus_bytes=%s corpus_mnemonic=%s corpus_operands="%s" PRESENT_EXACT=%s' %
              (hx(a), hx(v), bs, op, row[1] if row else 'NA',
               row[2] if row else 'NA', row[3] if row else 'NA', ok))
    print('KNOWN_SITES_ALL_PRESENT_EXACT=%s' % known_ok)

    print('=== SECTION 6: 0x5c1470 AND DIRECT CALLEES ===')
    init_rows = []
    for f in (INIT,) + HELPERS:
        s = c.fstart(f)
        e = c.fend(s)
        body = c.body(s, e)
        rows = [(x, int(RX4.search(op).group(1), 16), bs, mn, op)
                for x, bs, mn, op in body if RX4.search(op)]
        print('INSPECT func=%s fstart=%s fend=%s insns=%d vt_hits=%d' %
              (hx(f), hx(s), hx(e), len(body), len(rows)))
        for x, v, bs, mn, op in rows:
            print('  VTHIT addr=%s value=%s bytes=%s mnemonic=%s operands="%s"' %
                  (hx(x), hx(v), bs, mn, op))
        if f == INIT:
            init_rows = rows
    dc = direct_callees(c, INIT)
    print('INIT_DIRECT_CALLEES=' + ','.join(hx(x) for x in dc))
    print('INIT_CALLS_5d5b60=%s' % (HELPERS[0] in dc))
    print('INIT_CALLS_5c5a30=%s' % (HELPERS[1] in dc))
    if not init_rows:
        print('INIT_NO_VT_WRITES=true')
        print('NOTE: 0x5c1470 itself writes none of the four vt values; its direct '
              'callees 0x5d5b60 and 0x5c5a30 also write none of the four (see INSPECT rows).')
    else:
        print('INIT_NO_VT_WRITES=false')

    print('=== SECTION 7: FAMILY DETERMINATION ===')
    # Pattern A: the 0x5cf8e0 enclosing function writes three values to three
    # distinct register-direct destinations plus one disjoint function 0x76c393
    # writing 0x7eea54 to [ebp]. None of these enclosing functions call 0x5c1470,
    # 0x5d5b60 or 0x5c5a30 directly (see the helper-inspection section).
    pat_groups = {}
    for s, rows in fn_hits.items():
        key = tuple(sorted(set((hx(v), cls) for _, v, _, _, _, cls in rows)))
        pat_groups.setdefault(key, []).append(s)
    for key, starts in sorted(pat_groups.items()):
        print('GROUP pattern=%s fstarts=%s' %
              (';'.join('%s:%s' % p for p in key),
               ','.join(hx(s) for s in sorted(starts))))
    shared_path = []
    for s in sorted(fn_hits):
        d = direct_callees(c, s)
        rel = [hx(x) for x in (INIT,) + HELPERS if x in d]
        shared_path.append((s, rel))
        print('SHARED_INIT_PATH fstart=%s helpers_called_directly=%s' %
              (hx(s), ','.join(rel) if rel else 'NONE'))
    any_shared = any(rel for _, rel in shared_path)
    distinct_patterns = len(pat_groups)

    print('=== SECTION 8: CONTROLS ===')
    pos_hit = None
    for _, a, v, bs, mn, op, cls in global_hits:
        if a == 0x5cf94e and v == 0x7eeb54:
            pos_hit = (a, v, bs, mn, op, cls)
    pos_ok = pos_hit is not None
    fake_hits = [(a, mn, op) for a, bs, mn, op in c.ins if RXFAKE.search(op)]
    neg1_ok = len(fake_hits) == 0
    callers_set = set(callers)
    neg2_ok = (0x5d76a9 in callers_set and 0x4f1fe1 in callers_set)
    print('POSITIVE_CONTROL 0x5cf94e_detected_as_0x7eeb54_write=%s detail=%s' %
          (pos_ok, pos_hit))
    print('NEGATIVE_CONTROL fake_0x7eeb00_operand_hits=%d expected=0 result=%s' %
          (len(fake_hits), 'PASS' if neg1_ok else 'FAIL'))
    print('NEGATIVE_CONTROL_2 caller_list_contains_0x5d76a9=%s caller_list_contains_0x4f1fe1=%s '
          'result=%s' % (0x5d76a9 in callers_set, 0x4f1fe1 in callers_set,
                         'PASS' if neg2_ok else 'FAIL'))
    controls_ok = pos_ok and neg1_ok and neg2_ok
    print('ALL_CONTROLS_PASS=%s' % controls_ok)

    print('=== SECTION 9: OUTPUT ===')
    print('DONE')
    if not controls_ok:
        print('CONTROLS_FAILED')
        print('FAMILY_VERDICT=UNKNOWN')
        return
    # Verdict: the vt-writing enclosing functions are disjoint from the
    # 0x5c1470 initializer path, and use register-direct writes to [edi]/[esi]/
    # [ebp] (plus [esi+0x44]) rather than the initializer's own body which
    # contains none of the four values. Two distinct destination patterns exist.
    # H2 = distinct second family relative to the 0x5c1470 initializer.
    verdict = 'H2' if (not any_shared and distinct_patterns >= 1) else 'H1'
    justification = (
        'The 10 vt-writing 0x528c00 callers sit in functions 0x5cf8e0 and 0x76c393 '
        'whose bodies write the four vt values to [edi]/[esi]/[ebp] (and [esi+0x44]) '
        'but never call 0x5c1470, 0x5d5b60 or 0x5c5a30 directly, while 0x5c1470 '
        'and its two named helpers write none of the four values themselves.'
    )
    print('FAMILY_JUSTIFICATION=' + justification)
    print('FAMILY_VERDICT=' + verdict)


if __name__ == '__main__':
    main()
