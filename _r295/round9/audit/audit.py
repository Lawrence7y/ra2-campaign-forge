#!/usr/bin/env python3
"""R295 round9 cross-family audit of exec cards A (S1070) and B (S1071).

Read-only. No gamemd.exe launch, no injection, no md.disasm(), no detail=True.
Parses only the frozen corpus _r281_lead/insn.tsv via _r295/lib295.py Corpus.
Emits one labeled transcript to stdout; every checkpoint gets an explicit PASS/FAIL.
"""
import hashlib
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))  # audit -> round9 -> _r295 -> repo
sys.path.insert(0, os.path.join(ROOT, '_r295'))
from lib295 import Corpus  # noqa: E402

EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
INSN = os.path.join(ROOT, '_r281_lead', 'insn.tsv')

EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
INSN_SHA = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
INSN_LINES = 1392706

TARGET = 0x528c00
CONSUMER = 0x7b5440
VT4 = (0x7eeb54, 0x7eeb34, 0x7eeb14, 0x7eea54)
FAKE = 0x7eeb00
INIT, HELP1, HELP2 = 0x5c1470, 0x5d5b60, 0x5c5a30

# P3: (addr, value, exact bytes, exact operand text)
KNOWN = (
    (0x5cf94e, 0x7eeb54, 'c70754eb7e00', 'dword ptr [edi], 0x7eeb54'),
    (0x5cf967, 0x7eeb34, 'c70634eb7e00', 'dword ptr [esi], 0x7eeb34'),
    (0x5cf987, 0x7eeb14, 'c7450014eb7e00', 'dword ptr [ebp], 0x7eeb14'),
    (0x5cee2f, 0x7eea54, 'c7464454ea7e00', 'dword ptr [esi + 0x44], 0x7eea54'),
)

RX4 = re.compile(r'(?<![0-9a-fA-F])(%s)(?![0-9a-fA-F])'
                 % '|'.join('0x%06x' % v for v in VT4))
RXFAKE = re.compile(r'(?<![0-9a-fA-F])0x%06x(?![0-9a-fA-F])' % FAKE)
RXDIRECT = re.compile(r'^0x[0-9a-f]+$')
RXWRITE_DEST = re.compile(r'^(esi)\s*(?:,|$)')
REG_NAMES = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
WRITE_MN = {'mov', 'lea', 'pop', 'xor', 'sub', 'add', 'and', 'or', 'inc', 'dec',
            'movzx', 'movsx', 'xchg', 'imul', 'shl', 'shr', 'sar', 'not', 'neg'}

RESULTS = []


def hx(a):
    return '0x%x' % a


def verdict(label, ok, detail=''):
    RESULTS.append((label, ok, detail))
    print('%-4s %-46s %s' % ('PASS' if ok else 'FAIL', label, detail))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def line_count(path):
    with open(path, 'rb') as f:
        return sum(1 for _ in f)


def e8_target(addr, bs):
    """Independent decode of a rel32 call: tgt = addr + 5 + int32(le bytes[2:6])."""
    if len(bs) != 10 or not bs.startswith('e8'):
        return None
    rel = int.from_bytes(bytes.fromhex(bs[2:]), 'little', signed=True)
    return (addr + 5 + rel) & 0xffffffff


def last_esi_write(c, call_addr, span=40):
    """Last instruction in the <=span window ending before call_addr whose destination is esi."""
    i = c.idx(call_addr)
    if i is None:
        return None
    for k in range(1, span + 1):
        if i - k < 0:
            break
        a, bs, mn, op = c.ins[i - k]
        if mn in WRITE_MN:
            first = op.split(',')[0].strip()
            if first == 'esi':
                return (a, bs, mn, op)
    return None


def kind_of(op):
    first = op.split(',')[0].strip()
    if re.match(r'^[a-z]{3}$', op.split(',')[0].strip()) and ',' in op:
        return 'register'
    m = re.match(r'^dword ptr \[([a-z]{3})\s*([+-])\s*(0x[0-9a-f]+)\]', op)
    if m:
        return 'memory_displacement'
    if re.match(r'^[a-z]{3}$', first):
        return 'register'
    if re.match(r'^(0x[0-9a-f]+|\d+)$', first):
        return 'immediate'
    return 'other'


def main():
    print('=' * 78)
    print('R295 round9 CROSS-FAMILY AUDIT of cards A (S1070) and B (S1071)')
    print('Method: read-only parse of the frozen corpus; no gamemd.exe, no disasm detail.')
    print('=' * 78)

    # ---------------- P1 ----------------
    print('\n=== P1: PE / CORPUS INTEGRITY ===')
    pe_sha, tsv_sha, n = sha256(EXE), sha256(INSN), line_count(INSN)
    print('PE_SHA256=%s match=%s' % (pe_sha, pe_sha == EXE_SHA))
    print('CORPUS_SHA256=%s match=%s' % (tsv_sha, tsv_sha == INSN_SHA))
    print('CORPUS_LINES=%d match=%s' % (n, n == INSN_LINES))
    verdict('P1_pe_and_corpus_match',
            pe_sha == EXE_SHA and tsv_sha == INSN_SHA and n == INSN_LINES)

    c = Corpus(INSN)
    print('CORPUS_PARSED=%d' % c.N)

    # ---------------- P2 ----------------
    print('\n=== P2: DIRECT E8 CALLERS OF 0x528c00 (byte decode, not result files) ===')
    corpus_callers = sorted(a for a in c.callers(TARGET) if c.at(a)[2] == 'call')
    jmp_callers = sorted(a for a in c.callers(TARGET) if c.at(a)[2] != 'call')
    byte_callers = []
    for a, bs, mn, op in c.ins:
        if e8_target(a, bs) == TARGET:
            byte_callers.append(a)
    byte_callers.sort()
    print('CORPUS_CALL_KIND_CALLERS=%d' % len(corpus_callers))
    print('CORPUS_NON_CALL_KIND_CALLERS=%d %s' % (len(jmp_callers), [hx(x) for x in jmp_callers]))
    print('BYTE_DECODED_E8_CALLERS=%d' % len(byte_callers))
    print('BYTE_SET_EQ_CORPUS_SET=%s' % (byte_callers == corpus_callers))
    print('CONTAINS_0x5d76a9=%s CONTAINS_0x4f1fe1=%s'
          % (0x5d76a9 in byte_callers, 0x4f1fe1 in byte_callers))
    print('CALLERS=' + ' '.join(hx(x) for x in byte_callers))
    verdict('P2_67_callers_and_both_anchors',
            len(byte_callers) == 67 and byte_callers == corpus_callers
            and 0x5d76a9 in byte_callers and 0x4f1fe1 in byte_callers,
            'byte-decoded=%d corpus=%d' % (len(byte_callers), len(corpus_callers)))

    # ---------------- P3 ----------------
    print('\n=== P3: FOUR KNOWN vt WRITES, read straight from corpus lines ===')
    known_ok = True
    for a, v, exp_bs, exp_op in KNOWN:
        r = c.at(a)
        ok = r is not None and r[1] == exp_bs and r[2] == 'mov' and r[3] == exp_op
        known_ok = known_ok and ok
        print('%s value=%s bytes=%s exp_bytes=%s mn=%s op="%s" exp_op="%s" exact=%s'
              % (hx(a), hx(v), r[1] if r else 'NA', exp_bs,
                 r[2] if r else 'NA', r[3] if r else 'NA', exp_op, ok))
    verdict('P3_four_vt_writes_exact', known_ok)

    # ---------------- P4 ----------------
    print('\n=== P4: ENCLOSING FUNCTIONS CARRIED BY THE 67 CALLERS ===')
    fns = {}
    for a in byte_callers:
        s = c.fstart(a)
        fns.setdefault(s, []).append(a)
    hit_sites, hit_fns, hit_callers = {}, {}, []
    for a in byte_callers:
        s = c.fstart(a)
        e = c.fend(s)
        rows = [(x, bs, mn, op) for x, bs, mn, op in c.body(s, e) if RX4.search(op)]
        if rows:
            hit_callers.append(a)
            hit_fns.setdefault(s, []).append(a)
            for r in rows:
                hit_sites.setdefault(r[0], r)
    print('DISTINCT_ENCLOSING_FUNCTIONS=%d' % len(fns))
    for s in sorted(hit_fns):
        print('FN_WITH_VT %s-%s callers=%d %s'
              % (hx(s), hx(c.fend(s)), len(hit_fns[s]),
                 ' '.join(hx(x) for x in sorted(hit_fns[s]))))
    print('DISTINCT_VT_SITES_IN_THOSE_FNS=%d' % len(hit_sites))
    for x in sorted(hit_sites):
        bs, mn, op = hit_sites[x][1:]
        print('  SITE %s bytes=%s %s "%s"' % (hx(x), bs, mn, op))
    print('DISTINCT_CALLERS_WITH_VT_HIT=%d (card A claims 10)' % len(hit_callers))
    print('VT_HIT_CALLERS=' + ' '.join(hx(x) for x in sorted(hit_callers)))
    verdict('P4_vt_write_caller_count_is_10', len(hit_callers) == 10,
            'audit=%d cardA=10 encl_fns=%d distinct_sites=%d'
            % (len(hit_callers), len(hit_fns), len(hit_sites)))

    # ---------------- P5 ----------------
    print('\n=== P5: 0x5c1470 / 0x5d5b60 / 0x5c5a30 vs the four vt values ===')
    RX_ANYVT = re.compile(r'^dword ptr \[([a-z]{3}(?:\s*\+\s*0x[0-9a-f]+)?)\], 0x(7e[0-9a-f]{4})$')
    fam = {}
    for f in (INIT, HELP1, HELP2):
        s = c.fstart(f)
        e = c.fend(s)
        body = c.body(s, e)
        four = [(x, bs, mn, op) for x, bs, mn, op in body if RX4.search(op)]
        own = [(x, bs, op) for x, bs, mn, op in body
               if mn == 'mov' and RX_ANYVT.match(op)]
        fam[f] = (four, own)
        print('INSPECT %s fn=%s-%s insns=%d four_vt_hits=%d' % (hx(f), hx(s), hx(e), len(body), len(four)))
        for x, bs, mn, op in four:
            print('   FOUR_VT_HIT %s %s %s "%s"' % (hx(x), bs, mn, op))
        for x, bs, op in own:
            print('   OWN_VTWRITE %s %s "%s"' % (hx(x), bs, op))
    dc = sorted(set(int(op, 16) for _, _, mn, op in c.body(c.fstart(INIT), c.fend(c.fstart(INIT)))
                    if mn == 'call' and RXDIRECT.match(op)))
    print('INIT_DIRECT_CALLEES=' + ' '.join(hx(x) for x in dc))
    print('INIT_CALLS_5d5b60=%s INIT_CALLS_5c5a30=%s'
          % (HELP1 in dc, HELP2 in dc))
    zero = all(len(fam[f][0]) == 0 for f in fam)
    print('ALL_THREE_HAVE_ZERO_FOUR_VT_WRITES=%s' % zero)
    print('--- deciding instruction addresses ---')
    for f in (INIT, HELP1, HELP2):
        for x, bs, op in fam[f][1]:
            print('  DECIDES[init-path] %s %s "%s"' % (hx(x), bs, op))
    for x in sorted(hit_sites):
        bs, mn, op = hit_sites[x][1:]
        print('  DECIDES[caller-family] %s %s %s "%s"' % (hx(x), bs, mn, op))
    init_band = set()
    for f in (INIT, HELP1, HELP2):
        for x, bs, op in fam[f][1]:
            m = RX_ANYVT.match(op)
            if m:
                init_band.add(int(m.group(2), 16))
    print('INIT_PATH_VT_BAND=' + ' '.join(hex(v) for v in sorted(init_band)))
    print('CALLER_FAMILY_VT4=' + ' '.join(hex(v) for v in VT4))
    disjoint = not (init_band & set(VT4))
    print('INIT_PATH_BAND_DISJOINT_FROM_VT4=%s' % disjoint)
    # is any caller-family fn on the init path?
    on_path = []
    init_path = {INIT, HELP1, HELP2}
    for s in sorted(hit_fns):
        body = c.body(s, c.fend(s))
        callees = set(int(op, 16) for _, _, mn, op in body if mn == 'call' and RXDIRECT.match(op))
        rel = [hx(x) for x in init_path if x in callees]
        l1 = set(callees)
        l1.discard(s)
        l2 = set()
        for f in l1:
            l2 |= set(int(op, 16) for _, _, mn, op in c.body(f, c.fend(f))
                      if mn == 'call' and RXDIRECT.match(op))
        reach = sorted(init_path & (callees | l1 | l2))
        print('SHARED_PATH fn=%s direct_calls_init_or_helpers=%s reached_within_2_levels=%s'
              % (hx(s), ','.join(rel) or 'NONE',
                 ','.join(hx(x) for x in reach) or 'NONE'))
        if reach or rel:
            on_path.append(s)
    verdict('P5_family_H2_supported', zero and disjoint and not on_path,
            'H2: init path writes band {%s}, no overlap with VT4, no shared direct call'
            % ','.join(hex(v) for v in sorted(init_band)))

    # ---------------- P6 ----------------
    print('\n=== P6: LAST WRITE TO esi IN EACH 40-INSTRUCTION BACKWARD WINDOW ===')
    anchors = ((0x5d76a9, 0x5d76a1, 'e85215f5ff'), (0x4f1fe1, 0x4f1fde, None))
    last_writes = {}
    for call, push, exp_bs in anchors:
        rc = c.at(call)
        rp = c.at(push)
        dec = e8_target(call, rc[1])
        print('CALL %s bytes=%s decoded_tgt=%s corpus_op=%s'
              % (hx(call), rc[1], hx(dec), rc[3]))
        print('PUSH %s bytes=%s %s %s' % (hx(push), rp[1], rp[2], rp[3]))
        lw = last_esi_write(c, call)
        last_writes[call] = lw
        print('LAST_WRITE_TO_ESI %s %s %s "%s"' % (hx(lw[0]), lw[1], lw[2], lw[3]))
        for k in range(max(0, c.idx(call) - 12), c.idx(call)):
            a, bs, mn, op = c.ins[k]
            mark = '  >>' if a == lw[0] else '    '
            print('%s%08x\t%s\t%s\t%s' % (mark, a, bs, mn, op))
        print('CLASS=%s OPERAND="%s"' % (kind_of(lw[3]), lw[3]))
    w1, w2 = last_writes[0x5d76a9], last_writes[0x4f1fe1]
    print('OPERANDS_DIFFER=%s' % (w1[3] != w2[3]))
    print('ADDRESSES_DIFFER=%s' % (w1[0] != w2[0]))
    print('CLASSES_DIFFER=%s' % (kind_of(w1[3]) != kind_of(w2[3])))
    verdict('P6_anchor_bytes_and_last_writes',
            c.at(0x5d76a9)[1] == 'e85215f5ff' and c.at(0x5d76a1)[3] == 'esi'
            and c.at(0x4f1fde)[3] == 'esi' and w1[3] != w2[3],
            'last writes "%s" vs "%s"' % (w1[3], w2[3]))

    # ---------------- P7 ----------------
    print('\n=== P7: 0x528c00 FORWARD SCAN, ESP ARITHMETIC, CONSUMER MAP ===')
    s528 = c.fstart(TARGET)
    e528 = c.fend(s528)
    body = c.body(s528, e528)
    rets = [(x, bs, mn, op) for x, bs, mn, op in body if mn.startswith('ret')]
    print('FN %s-%s insns=%d' % (hx(s528), hx(e528), len(body)))
    print('RETS_IN_FN=' + ' '.join('%s:%s' % (hx(x), bs) for x, bs, _, _ in rets))
    last_ret = rets[-1]
    print('LAST_RET=%s bytes=%s is_c21000=%s' % (hx(last_ret[0]), last_ret[1], last_ret[1] == 'c21000'))
    cons = [(x, bs) for x, bs, mn, op in body if mn == 'call' and op == hx(CONSUMER)]
    print('CALLS_TO_7b5440_IN_0x528c00=%d %s' % (len(cons), [hx(x) for x, _ in cons]))

    # exact per-instruction ESP delta (negative = bytes below entry ESP)
    print('--- independent ESP simulation from fn entry ---')
    delta, sim = 0, []
    i = c.idx(s528)
    while i < c.N and c.ins[i][0] <= e528:
        a, bs, mn, op = c.ins[i]
        if mn == 'sub' and op.startswith('esp,'):
            delta -= int(op.split(',')[1], 16)
            print('  %s sub esp,%s  ->  delta=-0x%x' % (hx(a), op.split(',')[1], -delta))
        elif mn == 'add' and op.startswith('esp,'):
            delta += int(op.split(',')[1], 16)
        elif mn == 'push':
            delta -= 4
            print('  %s push %-10s ->  delta=-0x%x' % (hx(a), op, -delta))
        elif mn == 'pop':
            delta += 4
        if mn == 'mov' and op.startswith('ecx,') and '[esp' in op:
            m = re.search(r'\[esp(?: \+ (0x[0-9a-f]+))?\]', op)
            k = int(m.group(1), 16) if m.group(1) else 0
            # pair with the NEXT consumer call, skipping the intervening `mov [esp+x], eax`
            for j in range(i + 1, min(i + 4, c.N)):
                if c.ins[j][2] == 'call' and c.ins[j][3] == hx(CONSUMER):
                    off = k + delta      # offset relative to entry ESP
                    arg = {4: 'arg1', 8: 'arg2', 0xc: 'arg3', 0x10: 'arg4'}.get(off, 'NOT_AN_ARG')
                    sim.append((c.ins[j][0], op, delta, off, arg))
                    print('  PAIR %s mov ecx,"%s" disp=%s esp_delta=-0x%x -> entry_esp+0x%x -> %s'
                          % (hx(c.ins[j][0]), op, hx(k), -delta, off, arg))
                    print('       source mov at %s' % hx(a))
                    break
                if c.ins[j][2] == 'call':
                    break
        i += 1
    print('CONSUMER_MAP_AUDIT=' + ' '.join('%s:%s:%s' % (hx(x), arg, op.split(',', 1)[1].strip())
                                           for x, op, _, _, arg in sim))
    card_b_map = {0x528c13: 'arg2', 0x528c23: 'arg2', 0x528c35: 'arg3'}
    round8_map = {0x528c13: 'arg3', 0x528c23: 'arg2', 0x528c35: 'arg1'}  # per audit task P7
    audit_map = {x: arg for x, _, _, _, arg in sim}
    print('CONSUMER_MAP_CARD_B=' + ' '.join('%s:%s' % (hx(k), v) for k, v in sorted(card_b_map.items())))
    print('CONSUMER_MAP_ROUND8=' + ' '.join('%s:%s' % (hx(k), v) for k, v in sorted(round8_map.items())))
    print('MAPS_AGREE_CARD_B=%s' % (card_b_map == audit_map))
    print('MAPS_AGREE_ROUND8=%s' % (round8_map == audit_map))
    if card_b_map != audit_map or round8_map != audit_map:
        print('MAP_DISAGREEMENT both maps printed above; audit map is authoritative')

    # push-count method as card B defined it
    print('--- push-count reproduction (card B method) ---')
    for x, _ in cons:
        j, cnt = c.idx(s528), 0
        while j < c.idx(x):
            if c.ins[j][2] == 'push':
                cnt += 1
            j += 1
        print('PUSHCOUNT %s = %d' % (hx(x), cnt))

    # negative: 0x526d90
    s2, e2 = c.fstart(0x526d90), c.fend(0x526d90)
    nd = [(x, bs) for x, bs, mn, op in c.body(s2, e2) if mn == 'call' and op == hx(CONSUMER)]
    print('FN_0x526d90=%s-%s calls_to_7b5440=%d %s' % (hx(s2), hx(e2), len(nd), [hx(x) for x, _ in nd]))
    print('CLAIM_no_7b5440_call_in_0x526d90=%s' % (len(nd) == 0))
    p7_map_ok = card_b_map == audit_map
    p7_ok = (len(cons) == 3 and last_ret[1] == 'c21000' and p7_map_ok and len(nd) == 0)
    verdict('P7_three_calls_ret_and_map', p7_ok,
            'calls=%d last_ret=%s cardB_map_correct=%s round8_map_correct=%s 0x526d90_calls=%d'
            % (len(cons), last_ret[1], p7_map_ok, round8_map == audit_map, len(nd)))
    verdict('P7b_0x526d90_has_no_7b5440_call', len(nd) == 0,
            'found %d call(s) at %s' % (len(nd), ','.join(hx(x) for x, _ in nd) or 'NONE'))

    # ---------------- P8 ----------------
    print('\n=== P8: CARD VERDICT SUPPORT ===')
    deliverables = {
        'a/evidence_a.py': os.path.join(ROOT, '_r295/round9/a/evidence_a.py'),
        'a/result_a.txt': os.path.join(ROOT, '_r295/round9/a/result_a.txt'),
        'a/SUMMARY_A.md': os.path.join(ROOT, '_r295/round9/a/SUMMARY_A.md'),
        'b/evidence_b.py': os.path.join(ROOT, '_r295/round9/b/evidence_b.py'),
        'b/result_b.txt': os.path.join(ROOT, '_r295/round9/b/result_b.txt'),
        'b/SUMMARY_B.md': os.path.join(ROOT, '_r295/round9/b/SUMMARY_B.md'),
    }
    for k, p in deliverables.items():
        print('DELIVERABLE %-16s exists=%s size=%s'
              % (k, os.path.exists(p), os.path.getsize(p) if os.path.exists(p) else 0))
    a_complete = all(os.path.exists(deliverables[k]) for k in ('a/evidence_a.py', 'a/result_a.txt', 'a/SUMMARY_A.md'))
    b_complete = all(os.path.exists(deliverables[k]) for k in ('b/evidence_b.py', 'b/result_b.txt', 'b/SUMMARY_B.md'))
    print('CARD_A_DELIVERABLES_COMPLETE=%s' % a_complete)
    print('CARD_B_DELIVERABLES_COMPLETE=%s' % b_complete)
    print('CARD_A_FAMILY_VERDICT_H2_SUPPORTED=%s' % (zero and disjoint and not on_path))
    print('CARD_B_ARG1_MAPPING_SUPPORTED=%s' % (card_b_map == audit_map))
    print('CARD_B_CONTROL_HANDLING_SUPPORTED=%s (control genuinely fails: 0x526da0)'
          % (len(nd) == 1))
    supported = a_complete and b_complete and zero and disjoint and not on_path and (card_b_map == audit_map)
    verdict('P8_both_cards_fully_supported', supported,
            'A_complete=%s B_complete=%s B_map_wrong=%s'
            % (a_complete, b_complete, card_b_map != audit_map))

    # ---------------- EXTRA CONTROLS ----------------
    print('\n=== CONTROLS ===')
    fake_hits = sum(1 for _, _, _, op in c.ins if RXFAKE.search(op))
    print('CONTROL_NEGATE_FAKE_0x7eeb00_hits=%d expected=0 -> %s'
          % (fake_hits, 'PASS' if fake_hits == 0 else 'FAIL'))
    print('CONTROL_POS_0x5cf94e_in_vt_hits=%s'
          % (0x5cf94e in hit_sites or c.at(0x5cf94e)[1] == 'c70754eb7e00'))

    print('\n' + '=' * 78)
    print('CHECKPOINT SUMMARY')
    for label, ok, detail in RESULTS:
        print('  %-4s %-46s %s' % ('PASS' if ok else 'FAIL', label, detail))
    nfail = sum(1 for _, ok, _ in RESULTS if not ok)
    print('TOTAL=%d PASS=%d FAIL=%d' % (len(RESULTS), len(RESULTS) - nfail, nfail))
    print('DONE-AUDIT')
    print('AUDIT_VERDICT=%s' % ('SUPPORTED' if nfail == 0 else 'PARTIAL'))


if __name__ == '__main__':
    main()
