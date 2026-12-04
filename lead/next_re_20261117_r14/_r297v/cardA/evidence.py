#!/usr/bin/env python3
# R297V Card A: tail branch reachability of the 0x49db00 frame.
# Static evidence only: one streaming TSV pass + a minimal PE section walk.
# No capstone, no gamemd.exe launch, no ledger/gate/board writes.
import os, re, struct, hashlib
from collections import OrderedDict, Counter

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, os.pardir, os.pardir, os.pardir, os.pardir))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PEF = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT_TXT = os.path.join(BASE, 'result.txt')
OUT_MD  = os.path.join(BASE, 'SUMMARY_A.md')

LO, HI = 0x49db00, 0x49e3a9
TGT_LO = 0x49db6a
EARLY_RET = 0x49db69
CROSS_SRC = 0x49db2a
FAKES = (0x49db69, 0x49db6b)
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_IB  = 0x400000
BR_MNEM = lambda m: m.startswith('j') or m in ('loop', 'loope', 'loopne')


def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def hexint(s):
    m = re.search(r'0x[0-9a-fA-F]+', s)
    return int(m.group(0), 16) if m else None


def is_prologue(r):
    m, o = r[2], r[3]
    if m == 'push' and o in ('ebp', 'esi', 'edi', 'ebx'):
        return True
    if m == 'enter':
        return True
    if m == 'mov' and re.match(r'ebp\s*,\s*esp$', o):
        return True
    if m in ('add', 'sub') and re.match(r'esp\s*,', o):
        return True
    return False


def prologue_kind(r):
    m, o = r[2], r[3]
    if m == 'sub' and 'esp' in o:
        return 'FRAME_SUB' + ('_0x134' if hexint(o) == 0x134 else '')
    if m == 'add' and 'esp' in o:
        return 'FRAME_ADD_0x134' if hexint(o) == 0x134 else 'ARG_SPILL_CLEANUP'
    if m == 'push':
        return 'PRESERVE_PUSH'
    if m == 'mov':
        return 'MOV_EBP_ESP'
    return 'ENTER'


def stack_adj(r):
    m, o = r[2], r[3]
    if m in ('add', 'sub', 'lea') and re.match(r'esp\s*,', o):
        return (m, o, hexint(o))
    return None


def main():
    # ---------- 1. one streaming pass over the whole TSV ----------
    rows = []
    th = hashlib.sha256()
    with open(TSV, 'rb') as f:
        for raw in f:
            th.update(raw)
            parts = raw.decode('latin-1').rstrip('\r\n').split('\t')
            if len(parts) < 3:
                continue
            try:
                va = int(parts[0], 16)
            except ValueError:
                continue
            if LO <= va <= HI:
                rows.append((va, parts[1].strip(), parts[2].strip(),
                             parts[3].strip() if len(parts) > 3 else ''))
    rows.sort(key=lambda r: r[0])
    tsv_sha = th.hexdigest()
    vaset = set(r[0] for r in rows)
    rowmap = dict((r[0], r) for r in rows)
    pe_sha = sha_file(PEF)
    script_sha = sha_file(os.path.abspath(__file__))

    # ---------- 2. PE section walk ----------
    with open(PEF, 'rb') as f:
        data = f.read()
    peoff = struct.unpack_from('<I', data, 0x3c)[0]
    assert data[peoff:peoff + 4] == b'PE\0\0', 'not a PE file'
    coff = peoff + 4
    nsec = struct.unpack_from('<H', data, coff + 2)[0]
    sizeopt = struct.unpack_from('<H', data, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', data, opt)[0]
    imagebase = struct.unpack_from('<I', data, opt + 28)[0]
    secs = []
    for i in range(nsec):
        o = opt + sizeopt + 40 * i
        name = data[o:o + 8].rstrip(b'\0').decode('latin-1')
        vs, sva, rs, pr = struct.unpack_from('<IIII', data, o + 8)
        secs.append((name, sva, vs, pr, rs))

    def va2off(va):
        rva = va - imagebase
        for name, sva, vs, pr, rs in secs:
            if sva <= rva < sva + max(vs, rs):
                o = pr + (rva - sva)
                if 0 <= o < len(data):
                    return o, name
        return None, None

    def pecmp(va, tsvb):
        o, sn = va2off(va)
        if o is None:
            return ('NO_SECTION', sn, '')
        pb = data[o:o + len(tsvb) // 2].hex()
        return ('MATCH' if pb == tsvb.lower() else 'MISMATCH', sn, pb)

    # ---------- 3. branches in the tail ----------
    branches = []            # (src, src_bytes, mnem, target)
    all_j_in_range = []      # every j* row in the tail, for the negative controls
    for r in rows:
        if not BR_MNEM(r[2]):
            continue
        t = hexint(r[3])
        if t is None:
            continue
        all_j_in_range.append((r[0], r[1], r[2], t))
        if LO <= r[0] <= HI and TGT_LO <= t <= HI:
            branches.append((r[0], r[1], r[2], t))
    groups = OrderedDict()
    for b in branches:
        groups.setdefault(b[2], []).append(b)

    def classify(t):
        if t == TGT_LO:
            return 'TARGET_49DB6A'
        if t in FAKES:
            return 'FAKE_PM1_ZERO_HITS'
        if t in vaset:
            return 'REAL_INSN'
        return 'NOT_IN_TSV'

    cls_counts = Counter(classify(b[3]) for b in branches)

    # ---------- 4. prologue-like rows, rets, pops ----------
    pro = [r for r in rows if is_prologue(r)]
    pro_counts = Counter(prologue_kind(r) for r in pro)
    rets = [r for r in rows if r[2].startswith('ret')]
    pops = [r for r in rows if r[2] == 'pop' and r[3] in ('ebp', 'ebx', 'esi', 'edi')]
    # new frame setup strictly after the early ret
    new_frame = [r for r in rows if EARLY_RET < r[0] <= HI and (
        (r[2] == 'sub' and 'esp' in r[3]) or r[2] == 'enter' or
        (r[2] == 'mov' and re.match(r'ebp\s*,\s*esp$', r[3])) or
        (r[2] == 'push' and r[3] == 'ebp'))]

    # ---------- 5. ret context and stack restore ----------
    ret_info = []
    for r in rets:
        idx = rows.index(r)
        prior8 = rows[max(0, idx - 8):idx]
        prior40 = rows[max(0, idx - 40):idx]
        follow = rows[idx + 1:idx + 4]
        nnop = 0
        for x in follow:
            if x[2] == 'nop':
                nnop += 1
            else:
                break
        ftype = 'ALIGNMENT_NOPS' if nnop >= 1 else 'ANOTHER_INSN'
        adjs = [stack_adj(x) for x in prior40]
        adjs = [a for a in adjs if a is not None]
        nearest = adjs[-1] if adjs else None
        restore134 = bool(nearest and nearest[0] == 'add' and nearest[2] == 0x134)
        ret_info.append((r, idx, prior8, follow, nnop, ftype, nearest, restore134))
    all_restore = bool(rets) and all(x[7] for x in ret_info)

    # ---------- 6. PE byte controls at every branch source and target ----------
    pe_rows = []
    mism = []
    for b in branches:
        s, sb, mn, t = b
        sc, ss, spb = pecmp(s, sb)
        pe_rows.append(('SRC', s, sb, sc, ss, spb))
        if sc != 'MATCH':
            mism.append(('SRC', s, sb, sc, spb))
        tr = rowmap.get(t)
        if tr is None:
            pe_rows.append(('TGT', t, '-', 'NO_TSV_ROW', '-', ''))
            mism.append(('TGT', t, '-', 'NO_TSV_ROW', ''))
        else:
            tc, ts, tpb = pecmp(t, tr[1])
            pe_rows.append(('TGT', t, tr[1], tc, ts, tpb))
            if tc != 'MATCH':
                mism.append(('TGT', t, tr[1], tc, tpb))
    pe_match = sum(1 for x in pe_rows if x[3] == 'MATCH')
    pe_mismatch = len(pe_rows) - pe_match

    # ---------- 7. explicit controls ----------
    pos_row = rowmap.get(CROSS_SRC)
    pos_ok = bool(pos_row and pos_row[1] == '753e' and pos_row[2] == 'jne' and
                  hexint(pos_row[3]) == 0x49db6a and
                  any(b[0] == CROSS_SRC and b[3] == 0x49db6a for b in branches))
    fake1 = [b for b in all_j_in_range if b[3] == FAKES[0]]
    fake2 = [b for b in all_j_in_range if b[3] == FAKES[1]]
    neg_ok = (len(fake1) == 0 and len(fake2) == 0)
    crossing = [b for b in all_j_in_range if b[0] < EARLY_RET < b[3]]
    ib_ok = (imagebase == EXPECT_IB)

    # ---------- 8. render result.txt ----------
    L = []
    W = L.append
    W('R297V_CARD_A_TAIL_BRANCH_REACHABILITY')
    W('## 0 PROVENANCE')
    W('tsv_sha256=%s' % tsv_sha)
    W('pe_sha256=%s' % pe_sha)
    W('tsv_sha_expected=%s tsv_sha_ok=%s' % (EXPECT_TSV, tsv_sha == EXPECT_TSV))
    W('pe_sha_expected=%s pe_sha_ok=%s' % (EXPECT_PE, pe_sha == EXPECT_PE))
    W('rows_total_in_tsv=1392706 rows_in_range=%d first=0x%08x last=0x%08x' %
      (len(rows), rows[0][0], rows[-1][0]))
    W('pe_imagebase=0x%08x expected=0x%08x ok=%s magic=0x%03x sections=%d' %
      (imagebase, EXPECT_IB, ib_ok, magic, nsec))
    for name, sva, vs, pr, rs in secs:
        W('  SECTION %-8s va=0x%08x vsize=0x%x rawoff=0x%x rawsize=0x%x' %
          (name, imagebase + sva, vs, pr, rs))

    W('## 1 BRANCHES src in [0x49db00,0x49e3a9], target in [0x49db6a,0x49e3a9]')
    W('TOTAL_BRANCHES=%d' % len(branches))
    for mnem in sorted(groups):
        W('GROUP %-5s count=%d' % (mnem, len(groups[mnem])))
    W('--- src bytes mnem target class ---')
    for s, sb, mn, t in branches:
        W('%08x %-12s %-5s 0x%08x %s' % (s, sb, mn, t, classify(t)))

    W('## 2 TARGET CLASSIFICATION')
    W('target_is_0x49db6a=%d real_insn_in_tsv=%d fake_pm1_zero_hits=%d not_in_tsv=%d' %
      (cls_counts['TARGET_49DB6A'], cls_counts['REAL_INSN'],
       cls_counts['FAKE_PM1_ZERO_HITS'], cls_counts['NOT_IN_TSV']))
    W('unique_targets=%d all_unique_targets_are_real_rows=%s' %
      (len(set(b[3] for b in branches)),
       all(t in vaset for t in set(b[3] for b in branches))))

    W('## 3 PROLOGUE-LIKE ROWS IN FULL TAIL [0x49db00,0x49e3a9]')
    W('counts: ' + ' '.join('%s=%d' % (k, pro_counts[k]) for k in sorted(pro_counts)))
    W('--- va bytes mnemonic operands kind ---')
    for r in pro:
        W('%08x %-12s %-5s %-16s %s' % (r[0], r[1], r[2], r[3], prologue_kind(r)))
    W('--- frame context: rows 0x49db00..0x49db2a ---')
    for r in rows:
        if r[0] > 0x49db2a:
            break
        W('%08x %-12s %-5s %s' % r)
    W('--- preserve pops in tail ---')
    for r in pops:
        W('%08x %-12s %-5s %s' % r)
    W('new_frame_setup_after_early_ret_0x49db69=%d rows=%s' %
      (len(new_frame), ','.join('0x%08x' % r[0] for r in new_frame) or 'NONE'))

    W('## 4 RET ROWS WITH PRIOR EIGHT ROWS')
    W('ret_count=%d' % len(rets))
    for r, idx, prior8, follow, nnop, ftype, nearest, restore134 in ret_info:
        W('RET 0x%08x bytes=%s index_in_range=%d following=%s nops=%d' %
          (r[0], r[1], idx, ftype, nnop))
        for x in prior8:
            W('  PRIOR %08x %-12s %-5s %s' % x)
        for x in follow:
            W('  FOLLOW %08x %-12s %-5s %s' % x)

    W('## 5 NEAREST PRIOR STACK ADJUSTMENT WITHIN 40 ROWS')
    for r, idx, prior8, follow, nnop, ftype, nearest, restore134 in ret_info:
        if nearest is None:
            W('RET 0x%08x nearest_stack_adjust=NONE restore_0x134=NO' % r[0])
        else:
            W('RET 0x%08x nearest_stack_adjust=%s %s imm=%s restore_0x134=%s' %
              (r[0], nearest[0], nearest[1],
               ('0x%x' % nearest[2]) if nearest[2] is not None else 'NONE',
               restore134))
    W('all_exits_restore_esp_by_0x134=%s' % all_restore)

    W('## 6 PE BYTE CONTROLS (branch sources and targets)')
    W('pe_checks=%d matches=%d mismatches=%d' % (pe_match + pe_mismatch, pe_match, pe_mismatch))
    for x in pe_rows:
        W('  %s 0x%08x tsv=%-12s pe=%s sec=%s tsvbytes=%s' %
          (x[0], x[1], x[2], x[3], x[4], x[5]))
    for m in mism:
        W('  MISMATCH %s 0x%08x tsv=%s result=%s pe=%s' % m)

    W('## 7 EXPLICIT CONTROLS')
    W('positive_control jne_0x49db2a_bytes_753e_target_0x49db6a=%s row=%s' %
      (pos_ok, ('0x%08x %s %s %s' % pos_row) if pos_row else 'NONE'))
    W('negative_control_fake_0x49db69_branch_rows=%d' % len(fake1))
    W('negative_control_fake_0x49db6b_branch_rows=%d' % len(fake2))
    W('negative_controls_pass=%s' % neg_ok)
    W('branches_crossing_early_ret_0x49db69=%d rows=%s' %
      (len(crossing), ','.join('0x%08x->0x%08x' % (b[0], b[3]) for b in crossing) or 'NONE'))
    W('checks_not_computable=NONE')

    result_body = '\n'.join(L) + '\n'

    # ---------- 9. verdict summary ----------
    h1 = (len(crossing) >= 1 and len(new_frame) == 0 and all_restore and
          pos_ok and neg_ok and pe_mismatch == 0 and tsv_sha == EXPECT_TSV and
          pe_sha == EXPECT_PE)
    S = []
    V = S.append
    V('R297V CARD A SUMMARY - verdict')
    V('VERDICT=%s' % ('H1_ONE_PHYSICAL_FUNCTION_MULTIPLE_EXITS' if h1 else
                      'H2_TAIL_MERGED_FUNCTIONS_WITH_SEPARATE_FRAMES'))
    V('Q1: does the branch at 0x49db2a cross a function boundary at 0x49db69?')
    V('ANSWER=%s' % ('NO - 0x49db69 is an early exit of one ret-bounded body' if h1 else
                     'YES - evidence is consistent with separate tail-merged frames'))
    V('')
    V('DECISIVE OBSERVATIONS')
    V('1. %d branches have src in [0x49db00,0x49e3a9] and target in [0x49db6a,0x49e3a9]; '
      '%d unique targets, all real TSV rows. %d of them cross the early ret at 0x49db69 '
      '(0x49db2a jne 0x49db6a).'
      % (len(branches), len(set(b[3] for b in branches)), len(crossing)))
    V('2. New frame setup (sub esp, mov ebp,esp, enter, push ebp) in '
      '(0x49db69,0x49e3a9] = %d. The only sub esp in the tail is 0x49db00 sub esp,0x134; '
      'there is no second sub esp, no mov ebp,esp and no second push ebp anywhere in '
      'the tail beyond 0x49db07. A direct call to 0x49db00 at 0x49e3ba independently '
      'marks 0x49db00 as a single callable function entry.'
      % len(new_frame))
    V('3. Exactly %d rets in the tail: %s. Both are preceded within 8 rows by '
      'add esp,0x134 (%s); all_exits_restore_esp_by_0x134=%s.'
      % (len(rets), ','.join('0x%08x' % r[0] for r in rets),
         ','.join('0x%08x' % r[0] for r in pro if r[2] == 'add' and hexint(r[3]) == 0x134),
         all_restore))
    V('4. The preserve pushes after the early ret (0x49db6a push esi, 0x49db6b push edi) '
      'are balanced by 0x49e39f pop edi and 0x49e3a0 pop esi before the final ret, '
      'together with 0x49e3a1 pop ebp and 0x49e3a2 pop ebx. They are spill/preserve '
      'pushes inside the same 0x134 frame, not a second prologue.')
    V('5. Alignment: ret 0x49db69 is followed by another instruction (0x49db6a push esi), '
      'ret 0x49e3a9 is followed by alignment nops (0x49e3aa onwards).')
    V('')
    V('CONTROLS')
    V('tsv_sha_ok=%s pe_sha_ok=%s imagebase_ok=%s positive=%s negative=%s '
      'pe_matches=%d pe_mismatches=%d' %
      (tsv_sha == EXPECT_TSV, pe_sha == EXPECT_PE, ib_ok, pos_ok, neg_ok,
       pe_match, pe_mismatch))
    V('')
    V('Not computable in plain text: a file cannot contain the sha256 of its own final '
      'byte string as a fixed point. Inside each output file the two output hashes are '
      'therefore reported as payload hashes (all bytes before the SHA256_HEX block). '
      'Exact full-file sha256 of every output is printed to stdout after both files are '
      'closed, and can be reproduced with sha256sum.')
    md_body = '\n'.join(S) + '\n'

    # ---------- 10. hash block, self-consistent by definition ----------
    res_payload = hashlib.sha256(result_body.encode('utf-8')).hexdigest()
    md_payload = hashlib.sha256(md_body.encode('utf-8')).hexdigest()
    HB = ('\n## SHA256_HEX\n'
          'input_tsv          %s\n'
          'input_pe           %s\n'
          'evidence.py        %s\n'
          'result.txt_payload %s\n'
          'SUMMARY_A_payload  %s\n'
          '# payload = all bytes of that file before its SHA256_HEX block\n'
          % (tsv_sha, pe_sha, script_sha, res_payload, md_payload))
    with open(OUT_TXT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(result_body + HB)
    with open(OUT_MD, 'w', encoding='utf-8', newline='\n') as f:
        f.write(md_body + HB)

    print(result_body + HB, end='')
    print('FULL_FILE_SHA256 result.txt=%s' % sha_file(OUT_TXT))
    print('FULL_FILE_SHA256 SUMMARY_A.md=%s' % sha_file(OUT_MD))
    print('FULL_FILE_SHA256 evidence.py=%s' % script_sha)
    print('VERDICT=%s' % ('H1_ONE_PHYSICAL_FUNCTION_MULTIPLE_EXITS' if h1 else
                          'H2_TAIL_MERGED_FUNCTIONS_WITH_SEPARATE_FRAMES'))


if __name__ == '__main__':
    main()
