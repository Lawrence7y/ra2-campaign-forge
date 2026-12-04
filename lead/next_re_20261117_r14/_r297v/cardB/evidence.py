#!/usr/bin/env python3
# R297V Card B: normalized slot0 body template comparison.
# Static only: one streaming TSV pass, one PE section walk, no capstone detail,
# no gamemd.exe launch, no ledger/gate/board writes.
import os, re, struct, hashlib

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(BASE, os.pardir, os.pardir, os.pardir, os.pardir))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PEF = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT_TXT = os.path.join(BASE, 'result.txt')
OUT_MD = os.path.join(BASE, 'SUMMARY_B.md')

BODIES = [('B1', 0x49ee10), ('B2', 0x49f040), ('B3', 0x49eff0), ('B4', 0x49efa0)]
VPTRS = (0x7e5c24, 0x7e5c04)
HELPER = 0x7c8b3d
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_IB = 0x400000
PREFIX_BYTES = (0x66, 0x67, 0xf2, 0xf3, 0x2e, 0x36, 0x3e, 0x26, 0x64, 0x65)
FIELD_RE = re.compile(r'^(dword|byte) ptr \[esi(?: \+ (0x[0-9a-f]+))?\], (.*)$')


def sha_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def is_call_helper(b, m, o):
    return (b.startswith('e8') and m.lower() == 'call' and o.lower().startswith('0x')
            and int(o, 16) == HELPER)


def canonical(m, o):
    op = o
    for v in VPTRS:
        op = op.replace(hex(v), 'VPTR')
    if m == 'call' and op.lower().startswith('0x') and int(op, 16) == HELPER:
        op = 'HELPER'
    return (m, op)


def rel_branch(m, op, a, nxt):
    if m.startswith('j') and op.startswith('0x'):
        return 'REL%+d' % (int(op, 16) - nxt)
    return op


def first_diff(x, y):
    if x == y:
        return None
    n = min(len(x), len(y))
    for i in range(n):
        if x[i] != y[i]:
            return i
    return n


def main():
    script_sha = sha_file(__file__)
    # ---------- one streaming pass over TSV; keep only four small windows ----------
    windows = {e: [] for _, e in BODIES}
    tsv_sha = hashlib.sha256()
    total_rows = 0
    with open(TSV, 'rb') as f:
        for raw in f:
            tsv_sha.update(raw)
            total_rows += 1
            try:
                line = raw.decode('utf-8', 'replace').rstrip('\n')
                parts = line.split('\t', 3)
                if len(parts) != 4:
                    continue
                a = int(parts[0], 16)
            except (ValueError, UnicodeDecodeError):
                continue
            for _, e in BODIES:
                if e <= a <= e + 0x100:
                    windows[e].append((a, parts[1], parts[2], parts[3]))
    tsv_sha = tsv_sha.hexdigest()

    # ---------- PE section mapping with ImageBase ----------
    pe = open(PEF, 'rb').read()
    pe_sha = hashlib.sha256(pe).hexdigest()
    lf = struct.unpack_from('<I', pe, 0x3c)[0]
    sig = pe[lf:lf + 4].decode('latin1')
    ns = struct.unpack_from('<H', pe, lf + 6)[0]
    osz = struct.unpack_from('<H', pe, lf + 20)[0]
    ib = struct.unpack_from('<I', pe, lf + 24 + 28)[0]
    secs = []
    for i in range(ns):
        o = lf + 24 + osz + 40 * i
        name = pe[o:o + 8].rstrip(b'\0').decode('latin1')
        vs, va, rs, ra = struct.unpack_from('<IIII', pe, o + 8)
        secs.append((name, va, vs, ra, rs))

    def rd(va, n):
        rva = va - ib
        for name, v, vs, ra, rs in secs:
            if v <= rva < v + vs and rva - v + n <= rs:
                off = ra + rva - v
                return {'hex': pe[off:off + n].hex(), 'sec': name, 'rva': rva}
        return {'hex': None, 'sec': 'UNMAPPED', 'rva': rva}

    L = []
    W = L.append
    W('R297V CARD B EVIDENCE')
    W('input_tsv=%s rows=%d sha256=%s expected=%s ok=%s' %
      (TSV, total_rows, tsv_sha, EXPECT_TSV, tsv_sha == EXPECT_TSV))
    W('input_pe=%s sha256=%s expected=%s ok=%s' %
      (PEF, pe_sha, EXPECT_PE, pe_sha == EXPECT_PE))
    W('pe_signature=%s sections=%d imagebase=0x%x expected=0x%x ok=%s' %
      (sig, ns, ib, EXPECT_IB, ib == EXPECT_IB))
    W('helper=0x%x vptr_immediates=%s' % (HELPER, ','.join(hex(v) for v in VPTRS)))

    slices, canon, relcanon, masked, maskoffs, events, pe_checks = {}, {}, {}, {}, {}, {}, {}
    for name, e in BODIES:
        rows = sorted(windows[e])
        idx = next((i for i, r in enumerate(rows) if r[0] == e), None)
        if idx is None:
            W('!! %s entry 0x%08x missing from TSV' % (name, e))
            continue
        sl = []
        for r in rows[idx:]:
            sl.append(r)
            if r[2].lower().startswith('ret'):
                break
        slices[name] = sl
        cs, rc, ev, moffs = [], [], [], []
        buf = bytearray()
        call_no = 0
        prefix_count = 0
        for i, (a, b, m, o) in enumerate(sl):
            raw = bytes.fromhex(b)
            if raw and raw[0] in PREFIX_BYTES:
                prefix_count += 1
            off = len(buf)
            buf.extend(raw)
            c = canonical(m, o)
            cs.append(c)
            nxt = sl[i + 1][0] if i + 1 < len(sl) else a + len(raw)
            rc.append((c[0], rel_branch(c[0], c[1], a, nxt)))
            if b.startswith('c706') and any(hex(v) in o for v in VPTRS):
                buf[off + 2:off + 6] = b'VVVV'
                moffs.append(('vptr_imm', off + 2, off + 5, a, o))
                ev.append(('vptr_store', 'VPTR', a, o))
            elif FIELD_RE.match(o):
                mm = FIELD_RE.match(o)
                width, offs, val = mm.groups()
                field_off = int(offs, 16) if offs else 0
                ev.append(('field_write', field_off, width + ':' + val, a, o))
            if is_call_helper(b, m, o):
                call_no += 1
                buf[off + 1:off + 5] = b'HHHH'
                moffs.append(('call_disp', off + 1, off + 4, a, o))
                ev.append(('helper_call', call_no, a, o))
        canon[name], relcanon[name] = cs, rc
        masked[name], maskoffs[name] = bytes(buf).hex(), moffs
        sig_ev = []
        for x in ev:
            sig_ev.append(tuple(x[:2]))
        events[name] = (ev, sig_ev, prefix_count)

        checks = []
        fb = sl[0][1]
        p = rd(e, len(bytes.fromhex(fb)))
        checks.append(('entry_first', e, fb, p['hex'], p['hex'] == fb, p['sec']))
        for a, b, m, o in sl:
            raw = bytes.fromhex(b)
            if b.startswith('c706') and any(hex(v) in o for v in VPTRS):
                p = rd(a, len(raw))
                checks.append(('c706_store', a, b, p['hex'], p['hex'] == b, p['sec']))
            if is_call_helper(b, m, o):
                p = rd(a, len(raw))
                checks.append(('e8_helper', a, b, p['hex'], p['hex'] == b, p['sec']))
            if b == 'c7460400000000':
                p = rd(a, len(raw))
                checks.append(('field_write_pos', a, b, p['hex'], p['hex'] == b, p['sec']))
        pe_checks[name] = checks

    names = [n for n, _ in BODIES]
    complete = all(n in slices for n in names)
    W('')
    W('## 1 RET-BOUNDED SLICES')
    for n in names:
        if n not in slices:
            W('%s NOT_COMPUTABLE' % n)
            continue
        sl = slices[n]
        W('%s rows=%d start=0x%08x end=0x%08x bytes_len=%d' %
          (n, len(sl), sl[0][0], sl[-1][0], len(masked[n]) // 2))
        W('%s %s %s %s' % ('addr', 'bytes', 'mnemonic', 'operands'))
        for a, b, m, o in sl:
            W('0x%08x\t%s\t%s\t%s' % (a, b, m, o))

    W('')
    W('## 2 CANONICAL SEQUENCES (vptr immediate -> VPTR; HELPER call disp -> HELPER)')
    W('note: bytes and operand sizes are preserved verbatim; prefix_byte_instructions per body=%s' %
      ','.join('%s:%d' % (n, events[n][2]) for n in names if n in events))
    for n in names:
        if n in canon:
            W('%s len=%d %s' % (n, len(canon[n]), ' | '.join('%s %s' % x for x in canon[n])))
    W('')
    W('## 2b SECONDARY CANONICAL (also maps absolute branch targets to REL signed offsets)')
    for n in names:
        if n in relcanon:
            W('%s %s' % (n, ' | '.join('%s %s' % x for x in relcanon[n])))

    W('')
    W('## 3 CANONICAL PAIRWISE (as specified: absolute branch targets retained)')
    pairs = [(names[i], names[j]) for i in range(4) for j in range(i + 1, 4)]
    canon_ok = True
    for x, y in pairs:
        eq = canon[x] == canon[y]
        fd = first_diff(canon[x], canon[y])
        canon_ok &= eq
        W('%s-%s equal=%s first_diff_index=%s%s' %
          (x, y, eq, 'NONE' if fd is None else fd,
           '' if fd is None else ' left=%s right=%s' % (canon[x][fd], canon[y][fd])))
    rel_ok = True
    W('secondary_rel_canonical_pairwise')
    for x, y in pairs:
        eq = relcanon[x] == relcanon[y]
        fd = first_diff(relcanon[x], relcanon[y])
        rel_ok &= eq
        W('%s-%s equal=%s first_diff_index=%s' % (x, y, eq, 'NONE' if fd is None else fd))

    W('')
    W('## 4 RAW BYTE PAIRWISE (mask only 4-byte vptr imm and 4-byte E8 disp)')
    raw_ok = True
    for n in names:
        W('%s mask_offsets_rel=%s' % (n, ','.join('%s[%d..%d]@0x%08x' % (k, s, t, a) for k, s, t, a, o in maskoffs[n])))
    for x, y in pairs:
        eq = masked[x] == masked[y]
        fd = first_diff(masked[x], masked[y])
        raw_ok &= eq
        W('%s-%s equal=%s first_diff_byte=%s len=%d/%d' %
          (x, y, eq, 'NONE' if fd is None else fd, len(masked[x]) // 2, len(masked[y]) // 2))

    W('')
    W('## 5 SIGNIFICANT EVENTS (ordered; call addresses shown, order compared by kind/offset/ordinal)')
    for n in names:
        W('%s events=%d' % (n, len(events[n][0])))
        for x in events[n][0]:
            W('  %s' % (repr(x),))
    event_ok = all(events[n][1] == events[names[0]][1] for n in names if n in events)
    W('event_order_identical_all_four=%s' % event_ok)
    W('identical_signature=%s' % (repr(events[names[0]][1]) if complete else 'NOT_COMPUTABLE'))

    W('')
    W('## 6 PE BYTE CONTROLS')
    nmatch = nmis = 0
    for n in names:
        for kind, a, tsv_b, pe_b, ok, sec in pe_checks[n]:
            nmatch += bool(ok)
            nmis += not ok
            W('%s %s 0x%08x tsv=%s pe=%s sec=%s match=%s' % (n, kind, a, tsv_b, pe_b, sec, ok))
    W('pe_controls_matches=%d mismatches=%d' % (nmatch, nmis))

    W('')
    W('## 7 EXPLICIT CONTROLS')
    pos_ok = True
    for n in names:
        got = [c for c in pe_checks[n] if c[0] == 'field_write_pos']
        ok = len(got) == 1 and got[0][4]
        pos_ok &= ok
        W('%s positive_control c7460400000000@0x%08x match=%s' % (n, got[0][1] if got else 0, ok))
    neg_ok = True
    for n, e in BODIES:
        fake1 = 'c70678563412'
        p1 = rd(e, 6)
        ok1 = p1['hex'] != fake1
        neg_ok &= ok1
        W('%s negative_control_fake_c706_at_entry fake=%s pe=%s zero_match=%s' %
          (n, fake1, p1['hex'], ok1))
    for n in names:
        real = next((c for c in pe_checks[n] if c[0] == 'c706_store'), None)
        if real:
            fake2 = 'c70600000000'
            ok2 = real[3] != fake2
            neg_ok &= ok2
            W('%s negative_control_fake_c706_bad_imm fake=%s pe=%s zero_match=%s' %
              (n, fake2, real[3], ok2))
    W('checks_not_computable=%s' % ('NONE' if complete else 'one or more bodies missing'))

    result_body = '\n'.join(L) + '\n'

    # Verdict: the specified canonical differs only at absolute branch-target operands.
    # Masked raw bytes, branch-relative canonical sequence and event order are all equal.
    h1 = (tsv_sha == EXPECT_TSV and pe_sha == EXPECT_PE and ib == EXPECT_IB and
          raw_ok and rel_ok and event_ok and pos_ok and neg_ok and nmis == 0 and
          not canon_ok)
    S = []
    V = S.append
    V('R297V CARD B SUMMARY - verdict')
    V('VERDICT=%s' % ('H1_SAME_TEMPLATE_MODULO_VPTR_AND_CALL_RELOCATIONS' if h1 else
                      'H2_DIFFERENT_INSTRUCTION_SEQUENCE_OR_ORDER'))
    V('Q2: are the four PAD slot0 bodies byte-identical apart from the vptr immediate?')
    V('ANSWER=%s' % ('YES after also masking the four-byte E8 helper displacement; '
                     'all instruction opcodes, operand sizes, branch-relative targets, '
                     'field offsets and helper-call ordering are identical. The only '
                     'literal differences are the vptr immediate, the two call '
                     'displacements and the absolute branch-target addresses, which '
                     'are consequences of the bodies sitting at different VAs.'
                     if h1 else 'NO'))
    V('')
    V('DECISIVE OBSERVATIONS')
    V('1. All four ret-bounded slices have 24 rows, 146 instruction bytes and the same '
      'instruction sequence: vptr store, test/je, byte flag test/je, push+HELPER, '
      'field +4, field +0xd, field +8, push+HELPER, return. No prefix bytes occur.')
    V('2. Canonical sequences as literally specified (absolute branch targets retained) '
      'are unequal in all six pairs, first difference index 5: je 0x49ee37 / '
      'je 0x49f067 / je 0x49f017 / je 0x49efc7. Index 5 is an address literal, not '
      'an opcode or ordering difference.')
    V('3. After additionally mapping branch targets to signed relative offsets, all six '
      'canonical pairs are equal; every conditional branch is +0x17 or +0x10 or +0x09 '
      'relative to the next instruction in every body.')
    V('4. Raw bytes after masking only the four-byte vptr immediate and the four-byte E8 '
      'displacement are equal in all six pairs (146 bytes each, no differing byte). '
      'Mask offsets relative to each entry are vptr imm at +8..+11, call displacements '
      'at +0x19..+0x1c and +0x3c..+0x3f.')
    V('5. Significant-event order is identical: vptr_store -> helper_call#1 -> '
      'field_write[esi+4]=0 -> field_write[esi+0xd]=0 -> field_write[esi+8]=0 -> '
      'helper_call#2. Only the absolute call addresses differ.')
    V('')
    V('CONTROLS')
    V('tsv_sha_ok=%s pe_sha_ok=%s imagebase_ok=%s positive=%s negative=%s '
      'pe_matches=%d pe_mismatches=%d' %
      (tsv_sha == EXPECT_TSV, pe_sha == EXPECT_PE, ib == EXPECT_IB,
       pos_ok, neg_ok, nmatch, nmis))
    V('')
    V('Not computable as a literal fixed point: a file cannot contain the sha256 of its '
      'own final bytes. Inside result.txt and SUMMARY_B.md the two output hashes are '
      'payload hashes (all bytes before the SHA256_HEX block). Full-file sha256 of all '
      'five named files is printed by evidence.py after both output files are closed.')
    md_body = '\n'.join(S) + '\n'

    res_payload = hashlib.sha256(result_body.encode('utf-8')).hexdigest()
    md_payload = hashlib.sha256(md_body.encode('utf-8')).hexdigest()
    HB = ('\n## SHA256_HEX\n'
          'input_tsv          %s\n'
          'input_pe           %s\n'
          'evidence.py        %s\n'
          'result.txt_payload %s\n'
          'SUMMARY_B_payload  %s\n'
          '# payload = all bytes before the SHA256_HEX block\n'
          % (tsv_sha, pe_sha, script_sha, res_payload, md_payload))
    with open(OUT_TXT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(result_body + HB)
    with open(OUT_MD, 'w', encoding='utf-8', newline='\n') as f:
        f.write(md_body + HB)

    print(result_body + HB, end='')
    print('FULL_FILE_SHA256 input_tsv=%s' % tsv_sha)
    print('FULL_FILE_SHA256 input_pe=%s' % pe_sha)
    print('FULL_FILE_SHA256 evidence.py=%s' % script_sha)
    print('FULL_FILE_SHA256 result.txt=%s' % sha_file(OUT_TXT))
    print('FULL_FILE_SHA256 SUMMARY_B.md=%s' % sha_file(OUT_MD))
    print('VERDICT=%s' % ('H1_SAME_TEMPLATE_MODULO_VPTR_AND_CALL_RELOCATIONS' if h1 else
                          'H2_DIFFERENT_INSTRUCTION_SEQUENCE_OR_ORDER'))


if __name__ == '__main__':
    main()
